"""Fail-closed lifecycle execution for registered handlers."""

import getpass
import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from botocore.exceptions import ClientError

from . import manifests, registry
from .auth import caller_identity
from .handlers.s3 import S3Handler
from .handlers.sns import SNSHandler
from .handlers.sqs import SQSHandler
from .handlers.nat_gateway import NatGatewayHandler
from .handlers.ec2_volume import VolumeHandler
from .handlers.ec2_instance import InstanceHandler, InstanceReceipt
from .handlers.public_network import PublicInternetGatewayHandler, PublicRouteTableHandler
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
    if kind in registry.BLOCKED:
        raise ValueError(f"Resource type {kind} is blocked: {registry.BLOCKED[kind]}")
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
           dry_run: bool = False, *, plan: list[CreateSpec] | None = None,
           bundle: dict[str, str] | None = None) -> str | None:
    if not kinds:
        raise ValueError("Select at least one resource type.")
    if user_tags:
        parse_changes([f"{key}={value}" for key, value in user_tags.items()], [])
    ordered = ordered_plan(plan if plan is not None else plan_for_types(kinds, []))
    if Counter(item.kind for item in ordered) != Counter(kinds):
        raise ValueError("Creation plan must match the selected resources.")
    instances = [item for item in ordered if item.kind == "ec2-instance"]
    if instances:
        if len(instances) != 1 or Counter(kinds) != Counter(
                ["vpc", "subnet", "security-group", "ec2-instance"]) or \
                not isinstance(bundle, dict) or set(bundle) != {"image_id", "instance_type"} or \
                any(not isinstance(value, str) or not value for value in bundle.values()):
            raise ValueError("One instance bundle requires an approved AMI and instance type.")
        instance_spec = instances[0]
        if set(instance_spec.dependencies) != {item.key for item in ordered if item is not instance_spec}:
            raise ValueError("Instance bundle dependencies are incomplete.")
    elif bundle is not None:
        raise ValueError("AMI settings are only valid for an instance bundle.")
    plan_by_key = {item.key: item for item in ordered}
    for kind in kinds:
        if kind in registry.BLOCKED:
            raise ValueError(f"Resource type {kind} is blocked: {registry.BLOCKED[kind]}")
        handler_for(kind)
    for item in ordered:
        validate = getattr(handler_for(item.kind), "validate_plan_dependencies", None)
        if validate is not None:
            validate([plan_by_key[key].kind for key in item.dependencies])
    identity = guard(session)
    print(f"Account: {identity['Account']}\nARN: {identity['Arn']}\nRegion: {session.region_name}")
    if dry_run:
        return None
    image = handler_for("ec2-instance").image(session, bundle["image_id"]) if instances else None
    zone = handler_for("ec2-instance").availability_zone(session, bundle["instance_type"]) if instances else None
    if zone:
        print(f"Instance Availability Zone: {zone}")
    run_id = str(uuid.uuid4())
    owner = {"team": "omnitrix", "managed-by": "aws-resource-tool",
             "created-by": getpass.getuser(), "run-id": run_id}
    manifest = {"run_id": run_id, "account": identity["Account"],
                "region": session.region_name, "caller_arn": identity["Arn"],
                "created_at": now(), "resources": []}
    for item in ordered:
        record = {
            "key": item.key, "id": None, "name": f"aws-resource-{uuid.uuid4()}",
            "type": item.kind, "status": "PLANNED", "created": False,
            "dependencies": list(item.dependencies), "ownership_tags": owner.copy(),
            "created_at": now(),
        }
        if instances:
            if item is instance_spec:
                record["bundle_config"] = bundle.copy()
                record["best_effort_child_ownership"] = True
                record["best_effort_child_cleanup"] = True
            else:
                record["managed_parent"] = instance_spec.key
                if item.kind == "subnet":
                    record["availability_zone"] = zone
        manifest["resources"].append(record)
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
        if isinstance(handler, InstanceHandler):
            try:
                receipt = handler.launch(session, record["name"], {**user_tags, **owner}, dependencies,
                                         image, bundle["instance_type"])
            except ClientError as exc:
                metadata = exc.response.get("ResponseMetadata", {})
                if exc.operation_name == "RunInstances" and \
                        exc.response.get("Error", {}).get("Code") == "Unsupported" and \
                        metadata.get("HTTPStatusCode") == 400 and \
                        isinstance(metadata.get("RequestId"), str) and metadata["RequestId"]:
                    record["status"] = "CANCELLED"
                    record["launch_rejection"] = {"code": "Unsupported", "request_id": metadata["RequestId"]}
                    manifests.save(root, manifest)
                raise
        elif instances and record["type"] == "subnet":
            receipt = handler.create_in_zone(session, record["name"], {**user_tags, **owner},
                                             dependencies, zone)
        else:
            receipt = handler.create(session, record["name"], {**user_tags, **owner}, dependencies)
        if not isinstance(receipt, (CreatedResource, InstanceReceipt)) or \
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
        if isinstance(receipt, InstanceReceipt):
            record["launch_children"] = receipt.generated
        manifests.save(root, manifest)
        if not valid_identity:
            raise ValueError("Create returned an ID without creation evidence; manual investigation required.")
        if instances and record["type"] == "subnet":
            handler.verify_zone(session, record["id"], zone)
        if isinstance(handler, InstanceHandler):
            discover_instance(session, root, manifest, record, handler)
        if isinstance(handler, (PublicInternetGatewayHandler, PublicRouteTableHandler)):
            verify(session, manifest, record, statuses=("UNVERIFIED",), initializing=True)
            for key in record["dependencies"]:
                verify(session, manifest, by_key[key])

            def checkpoint(status: str, new_identity: str | None = None) -> None:
                guard(session)
                if status.endswith("_PENDING"):
                    actual = handler.read_tags(session, record["id"])
                    if any(actual.get(key) != value for key, value in record["ownership_tags"].items()):
                        raise ValueError("Ownership changed during public-network initialization.")
                    for key in record["dependencies"]:
                        verify(session, manifest, by_key[key])
                if new_identity is not None:
                    record["creation_identity"] = new_identity
                record["status"] = status
                manifests.save(root, manifest)

            handler.initialize_public(session, record["id"], record["creation_identity"],
                                      dependencies, checkpoint)
            record["initialized"] = True
            record["status"] = "UNVERIFIED"
            manifests.save(root, manifest)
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
        if isinstance(handler, VolumeHandler):
            state = handler.state(session, record["id"])
            if state != "available":
                raise ValueError(f"EBS volume provisioning is {state}; use status --recover.")
        if isinstance(handler, NatGatewayHandler):
            state = handler.state(session, record["id"])
            if state == "failed":
                record["status"] = "FAILED"
                manifests.save(root, manifest)
                raise ValueError("NAT gateway provisioning failed; delete the tracked run.")
            if state != "available":
                raise ValueError("NAT gateway provisioning is pending; use status --recover.")
        record["status"] = "ACTIVE"
        manifests.save(root, manifest)
    return run_id


def discover_instance(session, root: Path, manifest: dict, resource: dict,
                      handler: InstanceHandler) -> None:
    if resource.get("best_effort_child_ownership") is not True:
        raise ValueError("Instance child ownership acceptance is missing.")
    verify(session, manifest, resource, statuses=("UNVERIFIED",))

    def checkpoint(children: dict) -> None:
        resource["observed_children"] = children
        manifests.save(root, manifest)

    children = handler.discover(session, resource["id"], resource["creation_identity"],
                                resource["ownership_tags"], resource["launch_children"],
                                checkpoint, allow_missing_receipt=True)
    resource["children"] = children
    manifests.save(root, manifest)


def verify(session, manifest: dict, resource: dict, *, statuses: tuple[str, ...] = ("ACTIVE",),
           initializing: bool = False):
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
    if resource["status"] == "CLEANUP_READY" or (
            resource["status"] == "DELETE_PENDING" and resource.get("public_cleanup_prepared") is True):
        if not isinstance(handler, (PublicInternetGatewayHandler, PublicRouteTableHandler)):
            raise ValueError("Partial cleanup state is invalid for this resource.")
        if isinstance(handler, PublicRouteTableHandler):
            matcher = lambda session, resource_id, identity: handler.matches_cleanup_identity(
                session, resource_id, identity, resource.get("cleanup_route_acknowledged") is True,
                resource.get("cleanup_disassociation_acknowledged") is True
            )
        else:
            matcher = handler.matches_cleanup_identity
    else:
        matcher = handler.matches_creation_identity if initializing else handler.matches_identity
    if not matcher(session, resource["id"], resource["creation_identity"]):
        raise ValueError("Tracked resource identity has changed.")
    if resource["type"] == "subnet" and "availability_zone" in resource:
        handler.verify_zone(session, resource["id"], resource["availability_zone"])
    actual = handler.read_tags(session, resource["id"])
    if any(actual.get(k) != v for k, v in owner.items()):
        raise ValueError("Resource ownership could not be verified.")
    return handler


def public_cleanup_ready(session, root: Path, manifest: dict, resource: dict) -> None:
    candidate = dict(resource)
    if candidate["status"] == "PUBLIC_DISASSOC_ACK":
        candidate["cleanup_route_acknowledged"] = True
        candidate["cleanup_disassociation_acknowledged"] = True
    elif candidate["status"] != "PUBLIC_DETACH_ACK":
        raise ValueError("Public-network cleanup acknowledgement is invalid.")
    candidate["status"] = "CLEANUP_READY"
    verify(session, manifest, candidate, statuses=("CLEANUP_READY",))
    resource.update(candidate)
    manifests.save(root, manifest)


def observe_volume_deletion(session, root: Path, manifest: dict, resource: dict,
                            handler: VolumeHandler) -> tuple[str, bool]:
    """Record spaced absence observations without claiming verified deletion."""
    absent, detail = handler.deletion_observation(session, resource["id"], resource["creation_identity"])
    if not absent:
        resource["status"] = "DELETE_PENDING"
        resource.pop("absence_first_at", None)
        resource.pop("absence_last_at", None)
        resource.pop("absence_observations", None)
        manifests.save(root, manifest)
        return detail, True
    observed_at = datetime.fromisoformat(now())
    first_value = resource.get("absence_first_at")
    last_value = resource.get("absence_last_at")
    count = resource.get("absence_observations", 0)
    if first_value is None and last_value is None and count == 0:
        first = observed_at
        last = observed_at
        count = 1
    else:
        if not isinstance(first_value, str) or not isinstance(last_value, str) or \
                not isinstance(count, int) or count < 1:
            raise ValueError("Invalid volume deletion observation checkpoint.")
        first = datetime.fromisoformat(first_value)
        last = datetime.fromisoformat(last_value)
        if first.utcoffset() is None or last.utcoffset() is None or \
                observed_at < last or last < first:
            raise ValueError("Invalid volume deletion observation timestamps.")
        if (observed_at - last).total_seconds() >= 60:
            last = observed_at
            count += 1
    resource["absence_first_at"] = first.isoformat()
    resource["absence_last_at"] = last.isoformat()
    resource["absence_observations"] = count
    if count >= 3 and (last - first).total_seconds() >= 120:
        resource["status"] = "DELETION_ASSUMED"
        detail = "best-effort absence observed; deletion remains unverified and charges may continue"
    else:
        detail = f"{detail}; {count}/3 spaced observations recorded"
    manifests.save(root, manifest)
    return detail, True


def reconcile_rejected_launch(session, root: Path, run_id: str, event_id: str) -> tuple[str, bool]:
    """Reconcile a recorded CloudTrail rejection using best-effort absence checks."""
    try:
        if str(uuid.UUID(event_id)) != event_id:
            raise ValueError
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid CloudTrail event ID is required.") from exc
    manifest = manifests.load(root, run_id)
    if guard(session).get("Account") != manifest.get("account") or session.region_name != manifest.get("region"):
        raise ValueError("Manifest account or region does not match the caller.")
    parents = [item for item in manifest["resources"] if item.get("type") == "ec2-instance"]
    if len(parents) != 1:
        raise ValueError("Exactly one tracked instance is required.")
    parent = parents[0]
    if parent.get("status") != "CREATING" or parent.get("id") is not None or parent.get("created") is not False:
        raise ValueError("Instance launch is not in the expected uncertain state.")
    children = [item for item in manifest["resources"] if item.get("managed_parent") == parent.get("key")]
    if Counter(item.get("type") for item in children) != Counter(["vpc", "subnet", "security-group"]) or \
            set(parent.get("dependencies", [])) != {item.get("key") for item in children}:
        raise ValueError("Instance network dependencies are incomplete.")
    for child in children:
        verify(session, manifest, child)
    config = parent.get("bundle_config")
    if not isinstance(config, dict) or set(config) != {"image_id", "instance_type"} or \
            not isinstance(parent.get("name"), str):
        raise ValueError("Instance launch evidence is incomplete.")
    try:
        created_at = datetime.fromisoformat(manifest["created_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Manifest creation timestamp is invalid.") from exc
    if created_at.utcoffset() is None:
        raise ValueError("Manifest creation timestamp is invalid.")

    trail = session.client("cloudtrail")
    response = trail.lookup_events(LookupAttributes=[{"AttributeKey": "EventId", "AttributeValue": event_id}])
    events = response.get("Events")
    if response.get("NextToken") or not isinstance(events, list) or len(events) != 1 or \
            not isinstance(events[0], dict) or events[0].get("EventId") != event_id:
        raise ValueError("CloudTrail rejection evidence is incomplete.")
    try:
        event = json.loads(events[0]["CloudTrailEvent"])
        request = event["requestParameters"]
        event_time = datetime.fromisoformat(event["eventTime"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("CloudTrail rejection evidence is invalid.") from exc
    if not isinstance(event, dict) or not isinstance(request, dict) or event_time.utcoffset() is None or \
            event_time < created_at.replace(microsecond=0) or event.get("eventID") != event_id or \
            event.get("eventName") != "RunInstances" or event.get("eventSource") != "ec2.amazonaws.com" or \
            event.get("awsRegion") != manifest["region"] or event.get("recipientAccountId") != manifest["account"] or \
            not isinstance(event.get("userIdentity"), dict) or \
            event["userIdentity"].get("arn") != manifest["caller_arn"] or \
            event.get("errorCode") != "Client.Unsupported" or request.get("clientToken") != parent["name"] or \
            request.get("instanceType") != config["instance_type"] or request.get("instancesSet") != {
                "items": [{"imageId": config["image_id"], "minCount": 1, "maxCount": 1}]}:
        raise ValueError("CloudTrail rejection does not match the tracked launch.")

    token = None
    seen = set()
    found = False
    for _ in range(1000):
        params = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "RunInstances"}],
                  "StartTime": created_at.replace(microsecond=0)}
        if token is not None:
            params["NextToken"] = token
        page = trail.lookup_events(**params)
        entries = page.get("Events")
        if not isinstance(entries, list):
            raise ValueError("CloudTrail launch history is incomplete.")
        for entry in entries:
            try:
                details = json.loads(entry["CloudTrailEvent"])
                request_details = details["requestParameters"]
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("CloudTrail launch history is incomplete.") from exc
            if not isinstance(request_details, dict):
                raise ValueError("CloudTrail launch history is incomplete.")
            if request_details.get("clientToken") == parent["name"]:
                if details.get("eventID") != event_id:
                    raise ValueError("Another launch attempt used the tracked client token.")
                found = True
        token = page.get("NextToken")
        if token is None:
            break
        if not isinstance(token, str) or not token or token in seen:
            raise ValueError("CloudTrail pagination is invalid.")
        seen.add(token)
    else:
        raise ValueError("CloudTrail launch history exceeded the page limit.")
    if not found:
        raise ValueError("CloudTrail launch history does not yet include the rejection.")

    client = InstanceHandler.client(session)
    vpc = next(item["id"] for item in children if item["type"] == "vpc")
    checks = [
        (client.describe_instances(Filters=[{"Name": "client-token", "Values": [parent["name"]]}]), "Reservations"),
        (client.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [vpc]}]), "NetworkInterfaces"),
        (client.describe_volumes(Filters=[{"Name": "tag:run-id", "Values": [run_id]}]), "Volumes"),
    ]
    for response, key in checks:
        items = response.get(key)
        if not isinstance(items, list) or response.get("NextToken"):
            raise ValueError("Related resources listing is incomplete; launch remains uncertain.")
        if items:
            parent.pop("rejection_observations", None)
            parent.pop("rejection_first_at", None)
            parent.pop("rejection_last_at", None)
            parent.pop("rejection_event_id", None)
            manifests.save(root, manifest)
            raise ValueError("Related resources observed; launch remains uncertain.")

    observed_at = datetime.fromisoformat(now())
    first_value, last_value = parent.get("rejection_first_at"), parent.get("rejection_last_at")
    count = parent.get("rejection_observations", 0)
    if first_value is None and last_value is None and count == 0:
        first = last = observed_at
        count = 1
    else:
        if parent.get("rejection_event_id") != event_id or not isinstance(first_value, str) or \
                not isinstance(last_value, str) or not isinstance(count, int) or count < 1:
            raise ValueError("Rejected launch observation checkpoint is invalid.")
        first, last = datetime.fromisoformat(first_value), datetime.fromisoformat(last_value)
        if first.utcoffset() is None or last.utcoffset() is None or observed_at < last or last < first:
            raise ValueError("Rejected launch observation timestamps are invalid.")
        if (observed_at - last).total_seconds() >= 60:
            last = observed_at
            count += 1
    parent.update(rejection_event_id=event_id, rejection_first_at=first.isoformat(),
                  rejection_last_at=last.isoformat(), rejection_observations=count)
    if count >= 3 and (last - first).total_seconds() >= 120:
        parent["status"] = "CANCELLED"
        parent["launch_rejection"] = {"event_id": event_id, "code": "Unsupported", "best_effort": True}
        detail = "rejected launch reconciled; ready for network cleanup; absence remains unverified"
        unresolved = False
    else:
        detail = f"rejected launch observed; {count}/3 spaced absence observations recorded"
        unresolved = True
    manifests.save(root, manifest)
    return detail, unresolved


def check_instance_children(session, root: Path, manifest: dict, resource: dict,
                            handler: InstanceHandler) -> None:
    children = resource.get("children")
    if not isinstance(children, dict) or resource.get("best_effort_child_ownership") is not True:
        raise ValueError("Instance child ownership evidence is missing.")

    def checkpoint(observed: dict) -> None:
        resource["observed_children"] = observed
        manifests.save(root, manifest)

    observed = handler.discover(session, resource["id"], resource["creation_identity"],
                                resource["ownership_tags"], resource["launch_children"],
                                checkpoint, allow_missing_receipt=True)
    if any(observed.get(key) != children.get(key) for key in
           ("network_interfaces", "volumes", "network_interface_delete_on_termination",
            "missing_receipt_evidence")):
        raise ValueError("Instance generated children changed.")


def instance_tags_match(session, resource: dict, handler: InstanceHandler,
                        changes: dict[str, str | None]) -> bool:
    all_tags = [handler.read_tags(session, resource["id"])]
    all_tags.extend(handler.child_tags(session, resource["children"]).values())
    return all(
        all((key not in actual if value is None else actual.get(key) == value)
            for key, value in changes.items()) and
        all(actual.get(key) == value for key, value in resource["ownership_tags"].items())
        for actual in all_tags
    )


def observe_instance_deletion(session, root: Path, manifest: dict, resource: dict,
                              handler: InstanceHandler) -> str:
    if resource.get("best_effort_child_cleanup") is not True:
        raise ValueError("Instance child cleanup acceptance is missing.")
    absent, detail = handler.deletion_observation(
        session, resource["id"], resource["creation_identity"], resource.get("children"))
    if not absent:
        resource["status"] = "DELETE_PENDING"
        for key in ("absence_first_at", "absence_last_at", "absence_observations"):
            resource.pop(key, None)
        manifests.save(root, manifest)
        return detail
    observed_at = datetime.fromisoformat(now())
    first_value, last_value = resource.get("absence_first_at"), resource.get("absence_last_at")
    count = resource.get("absence_observations", 0)
    if first_value is None and last_value is None and count == 0:
        first = last = observed_at
        count = 1
    else:
        if not isinstance(first_value, str) or not isinstance(last_value, str) or \
                not isinstance(count, int) or count < 1:
            raise ValueError("Invalid instance deletion observation checkpoint.")
        first, last = datetime.fromisoformat(first_value), datetime.fromisoformat(last_value)
        if first.utcoffset() is None or last.utcoffset() is None or observed_at < last or last < first:
            raise ValueError("Invalid instance deletion observation timestamps.")
        if (observed_at - last).total_seconds() >= 60:
            last, count = observed_at, count + 1
    resource.update(absence_first_at=first.isoformat(), absence_last_at=last.isoformat(),
                    absence_observations=count)
    if count >= 3 and (last - first).total_seconds() >= 120:
        resource["status"] = "DELETION_ASSUMED"
        detail = "instance terminated; child absence unverified, network cleanup permitted"
    else:
        detail = f"{detail}; {count}/3 spaced observations recorded"
    manifests.save(root, manifest)
    return detail


def instance_cleanup_ready(resource: dict) -> bool:
    if resource.get("type") != "ec2-instance" or resource.get("status") != "DELETION_ASSUMED" or \
            resource.get("best_effort_child_cleanup") is not True or resource.get("created") is not True or \
            resource.get("delete_verified") is not True or resource.get("delete_acknowledged") is not True or \
            not isinstance(resource.get("children"), dict) or \
            not isinstance(resource.get("absence_observations"), int) or resource["absence_observations"] < 3:
        return False
    try:
        first = datetime.fromisoformat(resource["absence_first_at"])
        last = datetime.fromisoformat(resource["absence_last_at"])
    except (KeyError, TypeError, ValueError):
        return False
    return first.utcoffset() is not None and last.utcoffset() is not None and \
        (last - first).total_seconds() >= 120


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
    by_key = {resource.get("key", resource["id"]): resource for resource in manifest["resources"]}
    selected_keys = {resource.get("key", resource["id"]) for resource in resources}
    for resource in resources:
        parent_key = resource.get("managed_parent")
        if parent_key:
            parent = by_key.get(parent_key)
            if parent is None:
                raise ValueError("Managed parent is missing.")
            if parent["status"] not in ("CANCELLED", "DELETED", "DELETION_ASSUMED") and \
                    parent_key not in selected_keys:
                raise ValueError("Managed children cannot be selected independently.")
            if parent["status"] in ("CANCELLED", "DELETED"):
                siblings = {item["key"] for item in manifest["resources"]
                            if item.get("managed_parent") == parent_key and
                            item["status"] not in ("DELETED", "CANCELLED")}
                if operation != "delete" or not siblings <= selected_keys:
                    raise ValueError("Instance network cleanup requires the whole managed group.")
            if parent["status"] == "DELETION_ASSUMED":
                siblings = {item["key"] for item in manifest["resources"]
                            if item.get("managed_parent") == parent_key and item["status"] != "DELETED"}
                if operation != "delete" or not siblings <= selected_keys or not instance_cleanup_ready(parent):
                    raise ValueError("Instance network cleanup requires the whole managed group.")
        elif resource["type"] == "ec2-instance":
            siblings = {item["key"] for item in manifest["resources"]
                        if item.get("managed_parent") == resource["key"] and item["status"] != "DELETED"}
            if not siblings <= selected_keys:
                raise ValueError("Instance operations require the whole managed group.")
    if operation == "delete":
        key_for = lambda resource: resource.get("key", resource["id"])
        all_keys = {key_for(resource) for resource in manifest["resources"]}
        if any(dep not in all_keys for resource in manifest["resources"]
               for dep in resource["dependencies"]):
            raise ValueError("Manifest dependency is missing.")
        selected = {key_for(resource) for resource in resources}
        for resource in manifest["resources"]:
            assumed_instance = instance_cleanup_ready(resource)
            if resource.get("status") not in ("DELETED", "CANCELLED") and not assumed_instance and \
                    key_for(resource) not in selected and \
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
    statuses = ("ACTIVE", "FAILED", "CLEANUP_READY") if operation == "delete" else ("ACTIVE",)
    handlers = [verify(session, manifest, resource, statuses=statuses) for resource in resources]
    if dry_run:
        return
    for resource, handler in zip(resources, handlers):
        guard(session)
        verify(session, manifest, resource, statuses=statuses)
        if operation == "delete" and resource.get("managed_parent"):
            parent = by_key[resource["managed_parent"]]
            if parent["status"] == "DELETION_ASSUMED":
                instance_handler = registry.HANDLERS.get("ec2-instance")
                if not instance_cleanup_ready(parent) or not isinstance(instance_handler, InstanceHandler):
                    raise ValueError("Instance cleanup evidence is invalid.")
                detail = observe_instance_deletion(session, root, manifest, parent, instance_handler)
                if not instance_cleanup_ready(parent):
                    raise ValueError(f"Instance child cleanup is pending: {detail}")
        if operation == "tag":
            assert changes is not None
            if isinstance(handler, InstanceHandler):
                check_instance_children(session, root, manifest, resource, handler)
            resource["status"] = "TAG_PENDING"
            resource["pending_tags"] = changes
            manifests.save(root, manifest)
            handler.update_tags(session, resource["id"], changes)
            if isinstance(handler, InstanceHandler):
                for child_id in handler.child_tags(session, resource["children"]):
                    guard(session)
                    handler.update_tags(session, child_id, changes)
                check_instance_children(session, root, manifest, resource, handler)
                if not instance_tags_match(session, resource, handler, changes):
                    raise ValueError("Instance child tag readback did not match the requested changes.")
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
            partial_public = resource["status"] == "CLEANUP_READY"
            if isinstance(handler, InstanceHandler):
                check_instance_children(session, root, manifest, resource, handler)
                resource["status"] = "DELETE_PENDING"
                resource["delete_verified"] = True
                manifests.save(root, manifest)

                def checkpoint(children: dict) -> None:
                    resource["observed_children"] = children
                    manifests.save(root, manifest)

                handler.terminate(session, resource["id"], resource["creation_identity"],
                                  resource["ownership_tags"], resource["launch_children"],
                                  resource["children"], checkpoint, allow_missing_receipt=True)
                resource["delete_acknowledged"] = True
                manifests.save(root, manifest)
                raise ValueError("Instance termination is pending; use status --recover.")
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
            if isinstance(handler, (PublicInternetGatewayHandler, PublicRouteTableHandler)) and not partial_public:
                def checkpoint(status: str) -> None:
                    guard(session)
                    resource["status"] = status
                    manifests.save(root, manifest)

                handler.prepare_delete(session, resource["id"], resource["creation_identity"], checkpoint)
                public_cleanup_ready(session, root, manifest, resource)
                partial_public = True
            if partial_public:
                verify(session, manifest, resource, statuses=("CLEANUP_READY",))
                resource["public_cleanup_prepared"] = True
            resource["status"] = "DELETE_PENDING"
            resource["delete_verified"] = True
            manifests.save(root, manifest)
            if partial_public:
                if isinstance(handler, PublicRouteTableHandler):
                    handler.delete_partial(session, resource["id"], resource["creation_identity"],
                                           resource.get("cleanup_route_acknowledged") is True,
                                           resource.get("cleanup_disassociation_acknowledged") is True)
                else:
                    handler.delete_partial(session, resource["id"], resource["creation_identity"])
            else:
                handler.delete(session, resource["id"])
            resource["delete_acknowledged"] = True
            manifests.save(root, manifest)
            if isinstance(handler, VolumeHandler):
                detail, _ = observe_volume_deletion(session, root, manifest, resource, handler)
                raise ValueError(f"Deletion is pending: {detail}")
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
        elif status in ("PUBLIC_ATTACH_ACK", "PUBLIC_ASSOC_ACK"):
            if any(dep not in by_key or by_key[dep]["status"] != "ACTIVE"
                   for dep in resource["dependencies"]):
                results.append(f"{label}: public-network prerequisite not verified")
                unresolved = True
                continue
            for key in resource["dependencies"]:
                verify(session, manifest, by_key[key])
            verify(session, manifest, resource, statuses=(status,))
            resource["initialized"] = True
            resource["status"] = "ACTIVE"
            manifests.save(root, manifest)
            results.append(f"{label}: public-network initialization verified")
        elif status in ("PUBLIC_ATTACH_PENDING", "PUBLIC_ROUTE_PENDING", "PUBLIC_ASSOC_PENDING",
                        "PUBLIC_DETACH_PENDING", "PUBLIC_DISASSOC_PENDING"):
            results.append(f"{label}: public-network mutation outcome requires manual investigation")
            unresolved = True
        elif status in ("PUBLIC_DETACH_ACK", "PUBLIC_DISASSOC_ACK"):
            expected_kind = "public-internet-gateway" if status == "PUBLIC_DETACH_ACK" else "public-route-table"
            if resource["type"] != expected_kind or any(
                    dep not in by_key or by_key[dep]["status"] != "ACTIVE"
                    for dep in resource["dependencies"]):
                results.append(f"{label}: public-network cleanup prerequisite or state invalid")
                unresolved = True
                continue
            for key in resource["dependencies"]:
                verify(session, manifest, by_key[key])
            try:
                public_cleanup_ready(session, root, manifest, resource)
            except ValueError:
                results.append(f"{label}: public-network cleanup state unverified; manual investigation required")
                unresolved = True
                continue
            results.append(f"{label}: public-network cleanup verified; ready for deletion")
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
        elif status in ("UNVERIFIED", "PUBLIC_ROUTE_ACK", "TAG_PENDING"):
            if any(dep not in by_key or by_key[dep]["status"] != "ACTIVE"
                   for dep in resource["dependencies"]):
                results.append(f"{label}: prerequisite not verified")
                unresolved = True
                continue
            handler = handler_for(resource["type"])
            if status == "UNVERIFIED" and isinstance(handler, InstanceHandler):
                discover_instance(session, root, manifest, resource, handler)
            if status in ("UNVERIFIED", "PUBLIC_ROUTE_ACK") and isinstance(
                    handler, (PublicInternetGatewayHandler, PublicRouteTableHandler)) and \
                    not resource.get("initialized"):
                resource["status"] = "CLEANUP_READY"
                if status == "PUBLIC_ROUTE_ACK":
                    resource["cleanup_route_acknowledged"] = True
                try:
                    verify(session, manifest, resource, statuses=("CLEANUP_READY",))
                except ValueError:
                    resource["status"] = status
                    resource.pop("cleanup_route_acknowledged", None)
                    results.append(f"{label}: partial public-network identity unverified; manual investigation required")
                    unresolved = True
                    continue
                manifests.save(root, manifest)
                results.append(f"{label}: partial public network verified for cleanup")
                continue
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
                if resource["type"] == "subnet" and "availability_zone" in resource:
                    handler.verify_zone(session, resource["id"], resource["availability_zone"])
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
            if status == "UNVERIFIED" and isinstance(handler, VolumeHandler):
                state = handler.state(session, resource["id"])
                if state != "available":
                    results.append(f"{label}: EBS volume state {state}; provisioning unverified")
                    unresolved = True
                    continue
            if status == "UNVERIFIED" and isinstance(handler, NatGatewayHandler):
                state = handler.state(session, resource["id"])
                if state == "pending":
                    results.append(f"{label}: NAT gateway provisioning still pending")
                    unresolved = True
                    continue
                if state == "failed":
                    resource["status"] = "FAILED"
                    manifests.save(root, manifest)
                    results.append(f"{label}: NAT gateway failed; delete the tracked run")
                    continue
                if state != "available":
                    results.append(f"{label}: NAT gateway state requires manual investigation")
                    unresolved = True
                    continue
            if status == "TAG_PENDING":
                changes = resource.get("pending_tags")
                if not isinstance(changes, dict) or not changes:
                    results.append(f"{label}: tag outcome unknown; manual investigation required")
                    unresolved = True
                    continue
                if isinstance(handler, InstanceHandler):
                    check_instance_children(session, root, manifest, resource, handler)
                    if not instance_tags_match(session, resource, handler, changes):
                        results.append(f"{label}: instance child tags unverified; manual investigation required")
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
            if resource["type"] == "ec2-instance":
                handler = registry.HANDLERS.get("ec2-instance")
                if not isinstance(handler, InstanceHandler):
                    raise ValueError("Instance recovery handler is unavailable.")
                if resource.get("delete_acknowledged") is not True:
                    results.append(f"{label}: termination outcome unknown; manual investigation required")
                else:
                    results.append(f"{label}: {observe_instance_deletion(session, root, manifest, resource, handler)}")
                unresolved = True
                continue
            if resource["type"] == "ec2-volume":
                handler = registry.HANDLERS.get("ec2-volume")
                if not isinstance(handler, VolumeHandler):
                    raise ValueError("Volume recovery handler is unavailable.")
                if resource.get("delete_acknowledged") is not True:
                    results.append(f"{label}: deletion outcome unknown; manual investigation required")
                else:
                    observation, _ = observe_volume_deletion(session, root, manifest, resource, handler)
                    results.append(f"{label}: {observation}")
                unresolved = True
                continue
            handler = handler_for(resource["type"])
            if resource["type"] in ("dynamodb", "ecr", "s3", "sqs", "sns", "iam-policy",
                                     "dhcp-options", "eip", "nat-gateway", "ec2-volume",
                                     "public-internet-gateway", "public-route-table") and \
                    resource.get("delete_acknowledged") is not True:
                results.append(f"{label}: deletion outcome unknown; manual investigation required")
                unresolved = True
                continue
            if isinstance(handler, NatGatewayHandler) and not handler.matches_generation(
                    session, resource["id"], resource["creation_identity"]):
                results.append(f"{label}: NAT gateway identity is unverified")
                unresolved = True
                continue
            if handler.exists(session, resource["id"]):
                if not isinstance(handler, NatGatewayHandler):
                    verify(session, manifest, resource, statuses=("DELETE_PENDING",))
                results.append(f"{label}: deletion still pending")
                unresolved = True
            else:
                resource["status"] = "DELETED"
                resource["deleted_at"] = now()
                manifests.save(root, manifest)
                results.append(f"{label}: confirmed deleted")
        elif status == "DELETION_ASSUMED" and resource["type"] == "ec2-instance":
            handler = registry.HANDLERS.get("ec2-instance")
            if not isinstance(handler, InstanceHandler) or resource.get("created") is not True or \
                    not resource.get("creation_identity") or resource.get("delete_verified") is not True or \
                    resource.get("delete_acknowledged") is not True:
                results.append(f"{label}: termination evidence missing; manual investigation required")
            else:
                results.append(f"{label}: {observe_instance_deletion(session, root, manifest, resource, handler)}")
            unresolved = True
        elif status == "DELETION_ASSUMED" and resource["type"] == "ec2-volume":
            handler = registry.HANDLERS.get("ec2-volume")
            if not isinstance(handler, VolumeHandler) or resource.get("created") is not True or \
                    not resource.get("creation_identity") or resource.get("delete_verified") is not True or \
                    resource.get("delete_acknowledged") is not True:
                results.append(f"{label}: deletion evidence missing; manual investigation required")
            else:
                observation, _ = observe_volume_deletion(session, root, manifest, resource, handler)
                results.append(f"{label}: {observation}")
            unresolved = True
        elif status == "DELETION_ASSUMED":
            results.append(f"{label}: best-effort deletion assumed; absence unverified")
            unresolved = True
        elif status not in ("ACTIVE", "FAILED", "CLEANUP_READY", "DELETED", "CANCELLED"):
            results.append(f"{label}: unknown state; manual investigation required")
            unresolved = True
    return results, unresolved
