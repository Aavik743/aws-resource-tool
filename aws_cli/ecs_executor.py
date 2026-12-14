"""Offline-tested ECS bundle checkpoints and best-effort cleanup."""

import getpass
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import executor, manifests
from .models import CreateSpec, CreatedResource, Dependency
from .tags import parse_changes

KINDS = ("ecs-cluster", "ecs-task-definition", "ecs-service")
RISK_KEYS = ("accept_best_effort", "accept_best_effort_cleanup")
TASK_KEYS = ("image", "execution_role_arn", "task_role_arn")


def plan_for(kind: str) -> list[CreateSpec]:
    if kind not in KINDS:
        raise ValueError("Select an exact ECS resource type.")
    if kind != "ecs-service":
        return [CreateSpec(str(uuid.uuid4()), kind)]
    vpc = CreateSpec(str(uuid.uuid4()), "vpc")
    subnets = [CreateSpec(str(uuid.uuid4()), "subnet", (vpc.key,)) for _ in range(2)]
    group = CreateSpec(str(uuid.uuid4()), "security-group", (vpc.key,))
    cluster = CreateSpec(str(uuid.uuid4()), "ecs-cluster")
    definition = CreateSpec(str(uuid.uuid4()), "ecs-task-definition")
    children = [vpc, *subnets, group, cluster, definition]
    service = CreateSpec(str(uuid.uuid4()), kind, tuple(item.key for item in children))
    return executor.ordered_plan([*children, service])


def validate_config(kind: str, config: dict) -> None:
    required = {*RISK_KEYS} if kind == "ecs-cluster" else {*RISK_KEYS, *TASK_KEYS}
    if not isinstance(config, dict) or set(config) != required or any(
            config.get(key) is not True for key in RISK_KEYS):
        raise ValueError("ECS requires separate identity and cleanup risk approvals.")
    if kind != "ecs-cluster":
        executor.handler_for("ecs-task-definition").validate_config(config)


def validate_graph(plan: list[CreateSpec], kind: str) -> None:
    if kind != "ecs-service":
        if len(plan) != 1 or plan[0].kind != kind or plan[0].dependencies:
            raise ValueError("Select one standalone ECS type without dependencies.")
        return
    expected = ["vpc", "subnet", "subnet", "security-group", "ecs-cluster",
                "ecs-task-definition", "ecs-service"]
    if Counter(item.kind for item in plan) != Counter(expected):
        raise ValueError("An ECS service requires a complete dedicated managed bundle.")
    parent = next(item for item in plan if item.kind == kind)
    children = [item for item in plan if item is not parent]
    if len(parent.dependencies) != len(children) or set(parent.dependencies) != {item.key for item in children}:
        raise ValueError("ECS service dependencies are incomplete.")
    vpc = next(item for item in plan if item.kind == "vpc")
    if any(item.dependencies != ((vpc.key,) if item.kind in ("subnet", "security-group") else ())
           for item in children):
        raise ValueError("ECS dependencies must not reuse infrastructure.")


def create(session, root: Path, kinds: list[str], user_tags: dict[str, str],
           dry_run: bool, plan: list[CreateSpec] | None, config: dict | None) -> str | None:
    ordered = executor.ordered_plan(plan if plan is not None else executor.plan_for_types(kinds, []))
    kind = "ecs-service" if "ecs-service" in kinds else kinds[0]
    if kind not in KINDS or Counter(item.kind for item in ordered) != Counter(kinds):
        raise ValueError("ECS creation plan does not match the selection.")
    validate_config(kind, config)
    validate_graph(ordered, kind)
    if user_tags:
        parse_changes([f"{key}={value}" for key, value in user_tags.items()], [])
    for item in ordered:
        executor.handler_for(item.kind)
    identity = executor.guard(session)
    print(f"Account: {identity['Account']}\nARN: {identity['Arn']}\nRegion: {session.region_name}")
    if dry_run:
        return None
    if kind != "ecs-task-definition":
        executor.handler_for("ecs-cluster").verify_prerequisites(session)
    if kind != "ecs-cluster":
        executor.handler_for("ecs-task-definition").verify_prerequisites(session, config)
    zones = None
    if kind == "ecs-service":
        zones = executor.ApplicationLoadBalancerHandler.availability_zones(session)
    run_id = str(uuid.uuid4())
    owner = {"team": "omnitrix", "managed-by": "aws-resource-tool",
             "created-by": getpass.getuser(), "run-id": run_id}
    manifest = {"run_id": run_id, "account": identity["Account"], "region": session.region_name,
                "caller_arn": identity["Arn"], "created_at": executor.now(), "resources": []}
    parent = next(item for item in ordered if item.kind == kind)
    ordinal = 0
    for item in ordered:
        record = {"key": item.key, "id": None, "name": f"aws-resource-{uuid.uuid4()}",
                  "type": item.kind, "status": "PLANNED", "created": False,
                  "dependencies": list(item.dependencies), "ownership_tags": owner.copy(),
                  "created_at": executor.now()}
        if item.kind in KINDS:
            record["bundle_config"] = config.copy()
        if item.kind == "ecs-service":
            record["name"] = f"aws-resource-{uuid.uuid4().hex[:23]}"
        if kind == "ecs-service" and item is not parent:
            record["managed_parent"] = parent.key
            if item.kind == "subnet":
                record["availability_zone"] = zones[ordinal]
                record["cidr_block"] = f"10.0.{ordinal + 1}.0/24"
                ordinal += 1
        manifest["resources"].append(record)
    manifests.save(root, manifest)
    print(f"Run ID: {run_id}")
    by_key = {record["key"]: record for record in manifest["resources"]}
    for record in manifest["resources"]:
        for key in record["dependencies"]:
            executor.verify(session, manifest, by_key[key])
        dependencies = {key: Dependency(by_key[key]["type"], by_key[key]["id"])
                        for key in record["dependencies"]}
        handler = executor.handler_for(record["type"])
        executor.guard(session)
        record["status"] = "CREATING"
        manifests.save(root, manifest)
        if record["type"] in ("ecs-task-definition", "ecs-service"):
            receipt = handler.create_configured(session, record["name"], {**user_tags, **owner},
                                                dependencies, config)
        elif record["type"] == "subnet":
            receipt = handler.create_in_zone(session, record["name"], {**user_tags, **owner},
                                             dependencies, record["availability_zone"], record["cidr_block"])
        else:
            receipt = handler.create(session, record["name"], {**user_tags, **owner}, dependencies)
        if not isinstance(receipt, CreatedResource) or not isinstance(receipt.resource_id, str) or not receipt.resource_id:
            raise ValueError("ECS create returned no ID; outcome remains uncertain.")
        if any(other.get("id") == receipt.resource_id for other in manifest["resources"] if other is not record):
            record["reported_id"] = receipt.resource_id
            manifests.save(root, manifest)
            raise ValueError("ECS create returned a duplicate ID; outcome remains uncertain.")
        record.update(id=receipt.resource_id, status="UNVERIFIED",
                      created=isinstance(receipt.identity, str) and bool(receipt.identity))
        if record["created"]:
            record["creation_identity"] = receipt.identity
        manifests.save(root, manifest)
        if not record["created"]:
            raise ValueError("ECS create returned an ID without evidence; manual investigation required.")
        initialize = getattr(handler, "initialize", None)
        if initialize is not None:
            actual = handler.read_tags(session, record["id"])
            if any(actual.get(key) != value for key, value in owner.items()):
                raise ValueError("Networking ownership changed before restrictive initialization.")
            executor.guard(session)
            initialize(session, record["id"], record["creation_identity"], dependencies)
            record["initialized"] = True
            manifests.save(root, manifest)
        executor.verify(session, manifest, record, statuses=("UNVERIFIED",))
        record["status"] = "ACTIVE"
        manifests.save(root, manifest)
    return run_id


def _evidence(session, manifest: dict, resource: dict) -> None:
    if manifest.get("account") != executor.guard(session).get("Account") or manifest.get("region") != session.region_name:
        raise ValueError("Manifest account or region does not match the caller.")
    owner = resource.get("ownership_tags")
    if resource.get("created") is not True or not resource.get("id") or not resource.get("creation_identity") or \
            not isinstance(owner, dict) or owner.get("run-id") != manifest["run_id"] or \
            owner.get("team") != "omnitrix" or owner.get("managed-by") != "aws-resource-tool" or \
            not owner.get("created-by") or resource.get("base") is not None or "aws-resource-base" in owner:
        raise ValueError("ECS cleanup ownership or creation evidence is missing.")
    if resource["type"] in KINDS:
        config = resource.get("bundle_config")
        if not isinstance(config, dict) or any(config.get(key) is not True for key in RISK_KEYS):
            raise ValueError("ECS-specific risk acceptance is missing.")


def _absent(session, root: Path, manifest: dict, resource: dict) -> bool:
    _evidence(session, manifest, resource)
    handler = executor.handler_for(resource["type"])
    if resource["type"] == "ecs-service":
        def checkpoint(observed: dict) -> None:
            resource["observed_dependencies"] = observed
            manifests.save(root, manifest)

        return handler.deletion_observation(
            session, resource["id"], resource["creation_identity"], resource["ownership_tags"],
            checkpoint=checkpoint, observed_dependencies=resource.get("observed_dependencies"))
    if resource["type"] in KINDS:
        return handler.deletion_observation(session, resource["id"], resource["creation_identity"],
                                            resource["ownership_tags"])
    return not handler.exists(session, resource["id"])


def observe_deletion(session, root: Path, manifest: dict, resource: dict) -> bool:
    _evidence(session, manifest, resource)
    if resource.get("delete_verified") is not True or resource.get("delete_acknowledged") is not True:
        raise ValueError("ECS deletion outcome is unknown; do not repeat the mutation.")
    if not _absent(session, root, manifest, resource):
        for key in ("absence_first_at", "absence_last_at", "absence_observations"):
            resource.pop(key, None)
        manifests.save(root, manifest)
        return False
    stamp = datetime.fromisoformat(executor.now())
    count = resource.get("absence_observations", 0)
    first_value, last_value = resource.get("absence_first_at"), resource.get("absence_last_at")
    if first_value is None and last_value is None and count == 0:
        first = last = stamp
        count = 1
    else:
        if not isinstance(first_value, str) or not isinstance(last_value, str) or type(count) is not int or count < 1:
            raise ValueError("Invalid ECS deletion observation checkpoint.")
        first, last = datetime.fromisoformat(first_value), datetime.fromisoformat(last_value)
        if first.utcoffset() is None or last.utcoffset() is None or stamp < last or last < first:
            raise ValueError("Invalid ECS deletion observation timestamps.")
        if (stamp - last).total_seconds() >= 60:
            last, count = stamp, count + 1
    resource.update(absence_first_at=first.isoformat(), absence_last_at=last.isoformat(),
                    absence_observations=count)
    if executor.asg_absence_observed(resource):
        resource["status"] = "BUNDLE_CLEANUP_PENDING" if resource["type"] == "ecs-service" else "DELETION_ASSUMED"
    manifests.save(root, manifest)
    return executor.asg_absence_observed(resource)


def _wait(session, root: Path, manifest: dict, resource: dict, parent: dict | None) -> None:
    deadline = executor.monotonic() + 300
    while True:
        if parent is not None and not _absent(session, root, manifest, parent):
            raise ValueError("ECS service or task dependencies reappeared; cleanup is blocked.")
        if observe_deletion(session, root, manifest, resource):
            return
        remaining = deadline - executor.monotonic()
        if remaining <= 0:
            raise ValueError("ECS deletion is pending; five-minute wait expired. Run status --recover, then repeat delete.")
        executor.sleep(min(60, remaining))


def _request_delete(session, root: Path, manifest: dict, resource: dict) -> None:
    from .handlers.ecs import ECSDeleteRejected
    handler = executor.handler_for(resource["type"])
    if resource["type"] == "ecs-task-definition":
        if resource.get("deregister_acknowledged") is not True:
            executor.guard(session)
            resource["deregister_requested"] = True
            manifests.save(root, manifest)
            handler.deregister(session, resource["id"])
            resource["deregister_acknowledged"] = True
            manifests.save(root, manifest)
        executor.guard(session)
        if not handler.matches_deletion_identity(session, resource["id"], resource["creation_identity"]):
            raise ValueError("Deregistered task-definition identity changed before permanent deletion.")
        actual = handler.read_tags(session, resource["id"])
        if any(actual.get(key) != value for key, value in resource["ownership_tags"].items()):
            raise ValueError("Deregistered task-definition ownership changed before permanent deletion.")
        resource["permanent_delete_requested"] = True
        manifests.save(root, manifest)
        try:
            handler.request_deletion(session, resource["id"])
        except ECSDeleteRejected:
            resource.pop("permanent_delete_requested", None)
            manifests.save(root, manifest)
            raise
    else:
        executor.guard(session)
        handler.delete(session, resource["id"])
    resource["delete_acknowledged"] = True
    manifests.save(root, manifest)


def _validate_selection(session, manifest: dict, resources: list[dict], operation: str) -> list[dict]:
    by_key = {item["key"]: item for item in manifest["resources"]}
    requested = [item.get("key") for item in resources]
    if len(set(requested)) != len(requested) or any(key not in by_key for key in requested):
        raise ValueError("ECS selection must be uniquely manifest-tracked.")
    selected = set(requested)
    resources = [by_key[key] for key in requested]
    for item in resources:
        parent_key = item.get("managed_parent")
        if parent_key and parent_key not in selected:
            raise ValueError("Managed ECS children cannot be selected independently.")
        children = [child for child in manifest["resources"] if child.get("managed_parent") == item["key"]]
        if any(child["key"] not in selected and child["status"] not in ("DELETED", "DELETION_ASSUMED", "CANCELLED")
               for child in children):
            raise ValueError("ECS operations require the complete managed group.")
        if item["type"] == "ecs-service":
            graph = [CreateSpec(child["key"], child["type"], tuple(child["dependencies"]))
                     for child in [*children, item]]
            validate_graph(graph, "ecs-service")
        if any(key not in by_key for key in item["dependencies"]):
            raise ValueError("ECS manifest dependency is missing.")
    if operation == "delete":
        for item in manifest["resources"]:
            if item["key"] not in selected and item["status"] not in ("DELETED", "DELETION_ASSUMED", "CANCELLED") and \
                    selected.intersection(item["dependencies"]):
                raise ValueError("An active ECS dependent was not selected.")
        rank = {"ecs-service": 0, "ecs-task-definition": 1, "ecs-cluster": 2,
                "security-group": 3, "subnet": 4, "vpc": 5}
        resources.sort(key=lambda item: (rank.get(item["type"], 6), -manifest["resources"].index(item)))
    for item in resources:
        if item["status"] in ("DELETED", "CANCELLED"):
            if item["status"] == "CANCELLED" and (item.get("id") is not None or item.get("created") is not False):
                raise ValueError("Cancelled ECS resource has uncertain creation evidence.")
            continue
        _evidence(session, manifest, item)
        if item["status"] in ("DELETE_PENDING", "BUNDLE_CLEANUP_PENDING", "DELETION_ASSUMED"):
            if operation != "delete" or item.get("delete_verified") is not True:
                raise ValueError("ECS resource is not eligible for this operation.")
            if item.get("delete_acknowledged") is not True and not (
                    item["type"] == "ecs-task-definition" and item.get("deregister_acknowledged") is True and
                    item.get("permanent_delete_requested") is not True):
                raise ValueError("ECS deletion outcome is unknown; manual investigation required.")
            if item["status"] in ("BUNDLE_CLEANUP_PENDING", "DELETION_ASSUMED") and (
                    item.get("delete_acknowledged") is not True or not executor.asg_absence_observed(item)):
                raise ValueError("ECS completed cleanup observation evidence is missing.")
        else:
            executor.verify(session, manifest, item,
                            statuses=("ACTIVE", "FAILED") if operation == "delete" else ("ACTIVE",))
    return resources


def change(session, root: Path, manifest: dict, resources: list[dict],
           operation: str, changes: dict[str, str | None] | None, dry_run: bool) -> None:
    manifest = manifests.load(root, manifest["run_id"])
    resources = _validate_selection(session, manifest, resources, operation)
    if dry_run:
        return
    by_key = {item["key"]: item for item in manifest["resources"]}
    for item in resources:
        if item["status"] in ("DELETED", "CANCELLED"):
            continue
        parent = by_key.get(item.get("managed_parent"))
        handler = executor.handler_for(item["type"])
        if operation == "tag":
            executor.verify(session, manifest, item)
            item.update(status="TAG_PENDING", pending_tags=changes)
            manifests.save(root, manifest)
            executor.guard(session)
            handler.update_tags(session, item["id"], changes)
            executor.verify(session, manifest, item, statuses=("TAG_PENDING",))
            actual = handler.read_tags(session, item["id"])
            if any((key in actual if value is None else actual.get(key) != value)
                   for key, value in changes.items()):
                raise ValueError("ECS tag readback did not match; use status --recover.")
            item["status"] = "ACTIVE"
            del item["pending_tags"]
            manifests.save(root, manifest)
            continue
        if parent is not None:
            if parent["status"] == "CANCELLED":
                if parent.get("id") is not None or parent.get("created") is not False:
                    raise ValueError("ECS parent creation outcome is uncertain.")
            elif parent["status"] != "BUNDLE_CLEANUP_PENDING" or not _absent(session, root, manifest, parent):
                raise ValueError("ECS service and task dependencies must be absent before child cleanup.")
            if item["type"] not in KINDS:
                for dependency in manifest["resources"]:
                    if dependency.get("managed_parent") == parent["key"] and dependency["type"] in KINDS and \
                            dependency["status"] != "CANCELLED" and (
                                dependency["status"] != "DELETION_ASSUMED" or not _absent(session, root, manifest, dependency)):
                        raise ValueError("ECS cluster/task-definition cleanup must finish before networking.")
        if item["status"] == "BUNDLE_CLEANUP_PENDING":
            if not _absent(session, root, manifest, item):
                raise ValueError("ECS dependencies reappeared; cleanup is blocked.")
            continue
        if item["status"] == "DELETION_ASSUMED":
            if not _absent(session, root, manifest, item):
                raise ValueError("A previously absent ECS resource reappeared.")
            continue
        if item["status"] != "DELETE_PENDING":
            executor.verify(session, manifest, item, statuses=("ACTIVE", "FAILED"))
            item.update(status="DELETE_PENDING", delete_verified=True)
            manifests.save(root, manifest)
            _request_delete(session, root, manifest, item)
        elif item.get("delete_acknowledged") is not True:
            _request_delete(session, root, manifest, item)
        _wait(session, root, manifest, item, parent if parent and parent["status"] != "CANCELLED" else None)
    for item in resources:
        if item["status"] == "BUNDLE_CLEANUP_PENDING":
            children = [child for child in manifest["resources"] if child.get("managed_parent") == item["key"]]
            if all(child["status"] in ("DELETED", "CANCELLED", "DELETION_ASSUMED") for child in children):
                if not _absent(session, root, manifest, item):
                    raise ValueError("ECS service absence changed before bundle completion.")
                if any(child["status"] != "CANCELLED" and not _absent(session, root, manifest, child) for child in children):
                    raise ValueError("An ECS bundle child reappeared before completion.")
                item.update(status="DELETION_ASSUMED", deletion_observed_at=executor.now())
                manifests.save(root, manifest)


def recover_deletion(session, root: Path, manifest: dict, resource: dict) -> str:
    if resource["status"] == "DELETE_PENDING":
        if resource.get("delete_acknowledged") is not True:
            if resource["type"] == "ecs-task-definition" and resource.get("deregister_acknowledged") is True and \
                    resource.get("permanent_delete_requested") is not True:
                return "deregistered; repeat delete to request permanent revision deletion"
            return "deletion outcome unknown; manual investigation required"
        parent = next((item for item in manifest["resources"]
                       if item["key"] == resource.get("managed_parent")), None)
        if parent is not None and parent["status"] != "CANCELLED" and not _absent(session, root, manifest, parent):
            return "service/task dependencies still present; cleanup blocked"
        complete = observe_deletion(session, root, manifest, resource)
        return "best-effort absence observed; repeat delete to finish the bundle" if complete else "deletion still pending"
    return "best-effort deletion evidence only; repeat delete if managed children remain"
