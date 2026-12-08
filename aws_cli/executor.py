"""Fail-closed lifecycle execution for registered handlers."""

import getpass
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import manifests, registry
from .auth import caller_identity
from .handlers.s3 import S3Handler
from .handlers.sns import SNSHandler
from .handlers.sqs import SQSHandler
from .handlers.vpc import DhcpOptionsHandler
from .models import CreateSpec, CreatedResource, Dependency
from .safety import require_allowed_account
from .tags import parse_changes


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def guard(session) -> dict:
    identity = caller_identity(session)
    require_allowed_account(identity)
    return identity


def handler_for(kind: str):
    handler = registry.HANDLERS.get(kind)
    if handler is None:
        reason = registry.BLOCKED.get(kind, "Not implemented.")
        raise ValueError(f"Resource type {kind} is blocked: {reason}")
    return handler


def ordered_plan(plan: list[CreateSpec]) -> list[CreateSpec]:
    """Validate and order only explicitly selected operations."""
    by_key = {item.key: item for item in plan}
    if len(by_key) != len(plan) or any(not item.key or not item.kind for item in plan):
        raise ValueError("Invalid or duplicate creation operation.")
    if any(len(set(item.dependencies)) != len(item.dependencies) or
           any(dep not in by_key for dep in item.dependencies) for item in plan):
        raise ValueError("Creation dependency is missing or duplicated.")
    remaining = list(plan)
    ordered = []
    completed: set[str] = set()
    while remaining:
        ready = [item for item in remaining if set(item.dependencies) <= completed]
        if not ready:
            raise ValueError("Creation dependency cycle detected.")
        for item in ready:
            ordered.append(item)
            completed.add(item.key)
            remaining.remove(item)
    return ordered


def plan_for_types(kinds: list[str], edges: list[str]) -> list[CreateSpec]:
    """Build an explicit plan; dependency flags are unambiguous per type."""
    if edges and len(set(kinds)) != len(kinds):
        raise ValueError("Dependencies require each selected type to occur once.")
    keys = [str(uuid.uuid4()) for _ in kinds]
    deps: dict[str, list[str]] = {key: [] for key in keys}
    for edge in edges:
        child, separator, parent = edge.partition("=")
        if not separator or child not in kinds or parent not in kinds:
            raise ValueError("Use --depends-on CHILD=PARENT with selected resource types.")
        deps[keys[kinds.index(child)]].append(keys[kinds.index(parent)])
    return ordered_plan([CreateSpec(key, kind, tuple(deps[key]))
                         for key, kind in zip(keys, kinds)])


def create(session, root: Path, kinds: list[str], user_tags: dict[str, str],
           dry_run: bool = False, *, plan: list[CreateSpec] | None = None) -> str | None:
    if not kinds:
        raise ValueError("Select at least one resource type.")
    if user_tags:
        parse_changes([f"{key}={value}" for key, value in user_tags.items()], [])
    ordered = ordered_plan(plan if plan is not None else plan_for_types(kinds, []))
    if Counter(item.kind for item in ordered) != Counter(kinds):
        raise ValueError("Creation plan must match the selected resources.")
    plan_by_key = {item.key: item for item in ordered}
    for kind in kinds:
        handler_for(kind)
    for item in ordered:
        validate = getattr(handler_for(item.kind), "validate_plan_dependencies", None)
        if validate is not None:
            validate([plan_by_key[key].kind for key in item.dependencies])
    identity = guard(session)
    print(f"Account: {identity['Account']}\nARN: {identity['Arn']}\nRegion: {session.region_name}")
    if dry_run:
        return None
    run_id = str(uuid.uuid4())
    owner = {"team": "omnitrix", "managed-by": "aws-resource-tool",
             "created-by": getpass.getuser(), "run-id": run_id}
    manifest = {"run_id": run_id, "account": identity["Account"],
                "region": session.region_name, "caller_arn": identity["Arn"],
                "created_at": now(), "resources": []}
    for item in ordered:
        manifest["resources"].append({
            "key": item.key, "id": None, "name": f"aws-resource-{uuid.uuid4()}",
            "type": item.kind, "status": "PLANNED", "created": False,
            "dependencies": list(item.dependencies), "ownership_tags": owner.copy(),
            "created_at": now(),
        })
    manifests.save(root, manifest)
    print(f"Run ID: {run_id}")
    by_key = {record["key"]: record for record in manifest["resources"]}
    for record in manifest["resources"]:
        if any(by_key[key]["status"] != "ACTIVE" for key in record["dependencies"]):
            raise ValueError("A creation prerequisite is not verified active.")
        for key in record["dependencies"]:
            verify(session, manifest, by_key[key])
        dependencies = {key: Dependency(by_key[key]["type"], by_key[key]["id"])
                        for key in record["dependencies"]}
        guard(session)
        record["status"] = "CREATING"
        manifests.save(root, manifest)
        handler = handler_for(record["type"])
        receipt = handler.create(session, record["name"], {**user_tags, **owner}, dependencies)
        if not isinstance(receipt, CreatedResource) or \
                not isinstance(receipt.resource_id, str) or not receipt.resource_id:
            raise ValueError("Create returned no reliable identity; outcome remains uncertain.")
        if any(other["id"] == receipt.resource_id for other in manifest["resources"] if other is not record):
            record["reported_id"] = receipt.resource_id
            manifests.save(root, manifest)
            raise ValueError("Create returned a duplicate ID; outcome remains uncertain.")
        record["id"] = receipt.resource_id
        valid_identity = isinstance(receipt.identity, str) and bool(receipt.identity)
        if valid_identity:
            record["creation_identity"] = receipt.identity
        record["created"] = valid_identity
        record["status"] = "UNVERIFIED"
        manifests.save(root, manifest)
        if not valid_identity:
            raise ValueError("Create returned an ID without creation evidence; manual investigation required.")
        initialize = getattr(handler, "initialize", None)
        if initialize is not None:
            guard(session)
            if isinstance(handler, DhcpOptionsHandler):
                verify(session, manifest, record, statuses=("UNVERIFIED",))
                for key in record["dependencies"]:
                    verify(session, manifest, by_key[key])
                record["status"] = "ASSOCIATE_PENDING"
                manifests.save(root, manifest)
            initialize(session, record["id"], record["creation_identity"], dependencies)
            record["initialized"] = True
            record["status"] = "UNVERIFIED"
            manifests.save(root, manifest)
        if isinstance(handler, S3Handler):
            guard(session)
            handler.configure_public_access(session, record["id"])
            guard(session)
            handler.initialize_tags(session, record["id"], {**user_tags, **owner})
        elif isinstance(handler, (SQSHandler, SNSHandler)):
            if isinstance(handler, SQSHandler):
                record["creation_identity"] = handler.creation_identity(
                    session, record["id"], record["creation_identity"])
                manifests.save(root, manifest)
            guard(session)
            handler.initialize_tags(session, record["id"], record["creation_identity"],
                                    {**user_tags, **owner})
        verify(session, manifest, record, statuses=("UNVERIFIED",))
        record["status"] = "ACTIVE"
        manifests.save(root, manifest)
    return run_id


def verify(session, manifest: dict, resource: dict, *, statuses: tuple[str, ...] = ("ACTIVE",)):
    if manifest.get("account") != guard(session).get("Account"):
        raise ValueError("Manifest account does not match the caller.")
    if manifest.get("region") != session.region_name:
        raise ValueError("Manifest region does not match the selected region.")
    if resource.get("created") is not True or resource.get("status") not in statuses:
        raise ValueError("Resource is not verified active and tool-created.")
    if not resource.get("id") or not resource.get("creation_identity"):
        raise ValueError("Creation evidence is missing.")
    owner = resource.get("ownership_tags")
    if not isinstance(owner, dict) or owner.get("run-id") != manifest["run_id"] or \
            owner.get("team") != "omnitrix" or owner.get("managed-by") != "aws-resource-tool" or \
            not owner.get("created-by") or resource.get("base") is not None or \
            any(key in owner for key in ("aws-resource-base",)):
        raise ValueError("Resource ownership evidence is missing.")
    handler = handler_for(resource["type"])
    if not handler.exists(session, resource["id"]):
        raise ValueError("Tracked resource was not found; ownership could not be verified.")
    if not handler.matches_identity(session, resource["id"], resource["creation_identity"]):
        raise ValueError("Tracked resource identity has changed.")
    actual = handler.read_tags(session, resource["id"])
    if any(actual.get(k) != v for k, v in owner.items()):
        raise ValueError("Resource ownership could not be verified.")
    return handler


def change(session, root: Path, manifest: dict, resources: list[dict],
           operation: str, changes: dict[str, str | None] | None = None,
           dry_run: bool = False) -> None:
    if operation not in ("tag", "delete") or not resources:
        raise ValueError("Select at least one resource and a valid operation.")
    if operation == "tag":
        if changes is None:
            raise ValueError("Tag changes are required.")
        parse_changes([f"{k}={v}" for k, v in changes.items() if v is not None],
                      [k for k, v in changes.items() if v is None])
    guard(session)
    manifest = manifests.load(root, manifest["run_id"])
    ids = [r["id"] for r in resources]
    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate selected resource.")
    tracked = {r["id"]: r for r in manifest["resources"] if r["id"] is not None}
    if any(item not in tracked for item in ids):
        raise ValueError("A selected resource is not uniquely tracked.")
    resources = [tracked[item] for item in ids]
    if operation == "delete":
        key_for = lambda resource: resource.get("key", resource["id"])
        all_keys = {key_for(resource) for resource in manifest["resources"]}
        if any(dep not in all_keys for resource in manifest["resources"]
               for dep in resource["dependencies"]):
            raise ValueError("Manifest dependency is missing.")
        selected = {key_for(resource) for resource in resources}
        for resource in manifest["resources"]:
            if resource.get("status") not in ("DELETED", "CANCELLED") and key_for(resource) not in selected and \
                    selected.intersection(resource.get("dependencies", [])):
                raise ValueError("An active dependent resource was not selected.")
        ordered = []
        remaining = list(resources)
        while remaining:
            ready = [resource for resource in reversed(remaining) if not any(
                key_for(resource) in other.get("dependencies", [])
                for other in remaining if other is not resource
            )]
            if not ready:
                raise ValueError("Resource dependency cycle detected.")
            for resource in ready:
                ordered.append(resource)
                remaining.remove(resource)
        resources = ordered
    handlers = [verify(session, manifest, resource) for resource in resources]
    if dry_run:
        return
    for resource, handler in zip(resources, handlers):
        guard(session)
        verify(session, manifest, resource)
        if operation == "tag":
            assert changes is not None
            resource["status"] = "TAG_PENDING"
            resource["pending_tags"] = changes
            manifests.save(root, manifest)
            handler.update_tags(session, resource["id"], changes)
            actual = handler.read_tags(session, resource["id"])
            if any((key in actual if value is None else actual.get(key) != value)
                   for key, value in changes.items()):
                raise ValueError("Tag readback did not match the requested changes.")
            if any(actual.get(key) != value for key, value in resource["ownership_tags"].items()):
                raise ValueError("Ownership tag verification failed.")
            resource["status"] = "ACTIVE"
            del resource["pending_tags"]
            manifests.save(root, manifest)
        else:
            if isinstance(handler, DhcpOptionsHandler):
                by_key = {item.get("key", item["id"]): item for item in manifest["resources"]}
                for key in resource["dependencies"]:
                    verify(session, manifest, by_key[key])
                dependencies = {key: Dependency(by_key[key]["type"], by_key[key]["id"])
                                for key in resource["dependencies"]}
                resource["status"] = "RESTORE_PENDING"
                manifests.save(root, manifest)
                guard(session)
                handler.restore(session, resource["id"], resource["creation_identity"], dependencies)
                resource["restored"] = True
                manifests.save(root, manifest)
            resource["status"] = "DELETE_PENDING"
            resource["delete_verified"] = True
            manifests.save(root, manifest)
            handler.delete(session, resource["id"])
            resource["delete_acknowledged"] = True
            manifests.save(root, manifest)
            if not handler.exists(session, resource["id"]):
                resource["status"] = "DELETED"
                resource["deleted_at"] = now()
                manifests.save(root, manifest)
            else:
                raise ValueError("Deletion is pending; dependent resources were not deleted.")


def recover(session, root: Path, run_id: str) -> tuple[list[str], bool]:
    """Reconcile receipts and resume checkpointed initialization and cleanup."""
    manifest = manifests.load(root, run_id)
    identity = guard(session)
    if manifest.get("account") != identity.get("Account") or manifest.get("region") != session.region_name:
        raise ValueError("Manifest account or region does not match the caller.")
    by_key = {resource.get("key", resource["id"]): resource for resource in manifest["resources"]}
    results = []
    unresolved = False
    for resource in manifest["resources"]:
        status = resource["status"]
        label = resource.get("id") or resource.get("key")
        if status == "PLANNED":
            resource["status"] = "CANCELLED"
            manifests.save(root, manifest)
            results.append(f"{label}: cancelled unstarted operation")
        elif status == "CREATING":
            results.append(f"{label}: uncertain creation; manual investigation required")
            unresolved = True
        elif status in ("ASSOCIATE_PENDING", "RESTORE_PENDING"):
            if resource["type"] != "dhcp-options" or any(
                    dep not in by_key or by_key[dep]["status"] != "ACTIVE"
                    for dep in resource["dependencies"]):
                results.append(f"{label}: DHCP prerequisite or recovery state invalid")
                unresolved = True
                continue
            handler = verify(session, manifest, resource, statuses=(status,))
            for key in resource["dependencies"]:
                verify(session, manifest, by_key[key])
            dependencies = {key: Dependency(by_key[key]["type"], by_key[key]["id"])
                            for key in resource["dependencies"]}
            _, previous, current = handler.association(
                session, resource["id"], resource["creation_identity"], dependencies
            )
            expected = resource["id"] if status == "ASSOCIATE_PENDING" else previous
            if current != expected:
                results.append(f"{label}: DHCP association outcome unverified; manual investigation required")
                unresolved = True
                continue
            resource["initialized" if status == "ASSOCIATE_PENDING" else "restored"] = True
            resource["status"] = "ACTIVE"
            manifests.save(root, manifest)
            results.append(f"{label}: DHCP association verified; resource active")
        elif status in ("UNVERIFIED", "TAG_PENDING"):
            if any(dep not in by_key or by_key[dep]["status"] != "ACTIVE"
                   for dep in resource["dependencies"]):
                results.append(f"{label}: prerequisite not verified")
                unresolved = True
                continue
            handler = handler_for(resource["type"])
            initialize = getattr(handler, "initialize", None)
            if status == "UNVERIFIED" and initialize is not None:
                if resource.get("created") is not True or not resource.get("id") or \
                        not resource.get("creation_identity"):
                    results.append(f"{label}: creation evidence missing; manual investigation required")
                    unresolved = True
                    continue
                dependencies = {
                    key: Dependency(by_key[key]["type"], by_key[key]["id"])
                    for key in resource["dependencies"]
                }
                guard(session)
                if isinstance(handler, DhcpOptionsHandler):
                    verify(session, manifest, resource, statuses=("UNVERIFIED",))
                    for key in resource["dependencies"]:
                        verify(session, manifest, by_key[key])
                    resource["status"] = "ASSOCIATE_PENDING"
                    manifests.save(root, manifest)
                initialize(session, resource["id"], resource["creation_identity"], dependencies)
                resource["initialized"] = True
                resource["status"] = "UNVERIFIED"
                manifests.save(root, manifest)
            handler = verify(session, manifest, resource, statuses=(status,))
            if status == "TAG_PENDING":
                changes = resource.get("pending_tags")
                if not isinstance(changes, dict) or not changes:
                    results.append(f"{label}: tag outcome unknown; manual investigation required")
                    unresolved = True
                    continue
                actual = handler.read_tags(session, resource["id"])
                if any((key in actual if value is None else actual.get(key) != value)
                       for key, value in changes.items()):
                    results.append(f"{label}: tag changes not verified; manual investigation required")
                    unresolved = True
                    continue
                del resource["pending_tags"]
            resource["status"] = "ACTIVE"
            manifests.save(root, manifest)
            results.append(f"{label}: verified active")
        elif status == "DELETE_PENDING":
            if resource.get("created") is not True or not resource.get("id") or \
                    not resource.get("creation_identity") or resource.get("delete_verified") is not True:
                results.append(f"{label}: deletion evidence missing; manual investigation required")
                unresolved = True
                continue
            handler = handler_for(resource["type"])
            if resource["type"] in ("dynamodb", "ecr", "s3", "sqs", "sns", "iam-policy", "dhcp-options") and \
                    resource.get("delete_acknowledged") is not True:
                results.append(f"{label}: deletion outcome unknown; manual investigation required")
                unresolved = True
                continue
            if handler.exists(session, resource["id"]):
                verify(session, manifest, resource, statuses=("DELETE_PENDING",))
                results.append(f"{label}: deletion still pending")
                unresolved = True
            else:
                resource["status"] = "DELETED"
                resource["deleted_at"] = now()
                manifests.save(root, manifest)
                results.append(f"{label}: confirmed deleted")
        elif status not in ("ACTIVE", "DELETED", "CANCELLED"):
            results.append(f"{label}: unknown state; manual investigation required")
            unresolved = True
    return results, unresolved
