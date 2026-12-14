"""Fail-closed orchestration for the private RDS bundle."""

import getpass
import json
import os
import unicodedata
import uuid
from collections import Counter
from pathlib import Path

from . import executor, manifests
from .models import CreateSpec, CreatedResource, Dependency
from .tags import parse_changes

KINDS = ("rds-db-instance", "rds-db-snapshot")
SUBNET_GROUP = "rds-db-subnet-group"
AUTOMATED_BACKUP = "rds-db-automated-backup"
RISK_KEYS = ("accept_cost", "accept_name_race")
INSTANCE_KEYS = {
    "Engine", "EngineVersion", "DBInstanceClass", "AllocatedStorage",
    "MasterUsername", "DeletionProtection", "BackupRetentionPeriod", "MultiAZ",
    "PubliclyAccessible", "StorageEncrypted", "accept_subnet_group_name_race", *RISK_KEYS,
}
SNAPSHOT_KEYS = {"source_run", "source_key", *RISK_KEYS}


def plan_for(kind: str) -> list[CreateSpec]:
    if kind == "rds-db-snapshot":
        return [CreateSpec(str(uuid.uuid4()), kind)]
    if kind != "rds-db-instance":
        raise ValueError("Select an exact RDS resource type.")
    vpc = CreateSpec(str(uuid.uuid4()), "vpc")
    subnets = [CreateSpec(str(uuid.uuid4()), "subnet", (vpc.key,)) for _ in range(2)]
    group = CreateSpec(str(uuid.uuid4()), "security-group", (vpc.key,))
    subnet_group = CreateSpec(str(uuid.uuid4()), SUBNET_GROUP,
                              (vpc.key, *(item.key for item in subnets)))
    children = [vpc, *subnets, group, subnet_group]
    parent = CreateSpec(str(uuid.uuid4()), kind, tuple(item.key for item in children))
    return executor.ordered_plan([*children, parent])


def validate_config(kind: str, config: dict) -> None:
    if not isinstance(config, dict):
        raise ValueError("Explicit RDS configuration is required.")
    if kind == "rds-db-instance":
        if set(config) not in (INSTANCE_KEYS, INSTANCE_KEYS | {"master_password"}):
            raise ValueError("Invalid RDS instance configuration.")
        if config["accept_subnet_group_name_race"] is not True:
            raise ValueError("Separate DB subnet-group name-race acceptance is required.")
        password = config.get("master_password")
        if password is not None and (not isinstance(password, str) or not password):
            raise ValueError("The ephemeral master password is invalid.")
        executor.handler_for(kind).validate_config({k: v for k, v in config.items()
            if k not in ("master_password", "accept_subnet_group_name_race")})
    elif kind == "rds-db-snapshot":
        if set(config) != SNAPSHOT_KEYS or any(config.get(k) is not True for k in RISK_KEYS) or any(
                not isinstance(config.get(k), str) or not config[k] for k in ("source_run", "source_key")):
            raise ValueError("Snapshot requires a tracked source and explicit cost and race approval.")
        manifests.path_for(Path("."), config["source_run"])
    else:
        raise ValueError("Select an exact RDS resource type.")


def _validate_tags(tags: dict[str, str | None]) -> None:
    def supported(value: str) -> bool:
        return all(ch in "_.:/=+-@" or unicodedata.category(ch)[0] in "LNZ" for ch in value)

    for key, value in tags.items():
        if not isinstance(key, str) or not 1 <= len(key) <= 128 or \
                key.lower().startswith(("aws:", "rds:")) or not supported(key):
            raise ValueError("RDS tag key is invalid or reserved.")
        if value is not None and (not isinstance(value, str) or len(value) > 256 or not supported(value)):
            raise ValueError("RDS tag value is invalid.")


def _validate_graph(plan: list[CreateSpec], kind: str) -> None:
    if kind == "rds-db-snapshot":
        if len(plan) != 1 or plan[0].kind != kind or plan[0].dependencies:
            raise ValueError("A standalone snapshot has no local creation dependencies.")
        return
    expected = ["vpc", "subnet", "subnet", "security-group", SUBNET_GROUP, kind]
    if Counter(item.kind for item in plan) != Counter(expected):
        raise ValueError("RDS requires its complete dedicated private bundle.")
    parent = next(item for item in plan if item.kind == kind)
    children = [item for item in plan if item is not parent]
    vpc = next(item for item in children if item.kind == "vpc")
    subnets = [item for item in children if item.kind == "subnet"]
    subnet_group = next(item for item in children if item.kind == SUBNET_GROUP)
    if set(parent.dependencies) != {item.key for item in children} or \
            len(parent.dependencies) != len(children) or vpc.dependencies or any(
                item.dependencies != (vpc.key,) for item in children
                if item.kind in ("subnet", "security-group")) or \
            set(subnet_group.dependencies) != {vpc.key, *(item.key for item in subnets)} or \
            len(subnet_group.dependencies) != 3:
        raise ValueError("RDS managed dependency graph is invalid.")


def _source(session, root: Path, config: dict) -> tuple[dict, dict]:
    try:
        lock_owner = (root / ".mutation.lock").read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError("Snapshot source selection requires the manifest mutation lock.") from exc
    if lock_owner != str(os.getpid()):
        raise ValueError("Snapshot source selection requires the caller's manifest mutation lock.")
    manifest = manifests.load(root, config["source_run"])
    resources = [item for item in manifest["resources"] if item.get("key") == config["source_key"]]
    if len(resources) != 1 or resources[0].get("type") != "rds-db-instance":
        raise ValueError("Snapshot source must be a tracked RDS instance.")
    resource = resources[0]
    executor.verify(session, manifest, resource)
    if resource.get("bundle_config", {}).get("accept_name_race") is not True:
        raise ValueError("Snapshot source has no recorded RDS race acceptance.")
    handler = executor.handler_for("rds-db-instance")
    if handler.state(session, resource["id"]) != "available":
        raise ValueError("Snapshot source is not available.")
    return manifest, resource


def _receipt(root: Path, manifest: dict, record: dict, receipt: CreatedResource) -> None:
    if not isinstance(receipt, CreatedResource) or not isinstance(receipt.resource_id, str) or \
            not receipt.resource_id:
        raise ValueError("RDS create returned no ID; outcome is uncertain.")
    if any(item is not record and item.get("id") == receipt.resource_id for item in manifest["resources"]):
        record["reported_id"] = receipt.resource_id
        manifests.save(root, manifest)
        raise ValueError("Duplicate RDS creation ID; outcome is uncertain.")
    record.update(id=receipt.resource_id, status="UNVERIFIED",
                  created=isinstance(receipt.identity, str) and bool(receipt.identity))
    if record["created"]:
        record["creation_identity"] = receipt.identity
    manifests.save(root, manifest)
    if not record["created"]:
        raise ValueError("RDS creation evidence missing; manual investigation required.")


def _record_backup(root: Path, manifest: dict, parent: dict) -> dict | None:
    children = [item for item in manifest["resources"]
                if item.get("managed_parent") == parent["key"] and item.get("automated_backup") is True]
    if len(children) > 1:
        raise ValueError("Multiple RDS automated-backup records require investigation.")
    if not children:
        raise ValueError("The pre-recorded automated-backup intent is missing.")
    backup = children[0]
    if backup.get("id") is not None:
        return backup
    if backup.get("status") != "CREATING" or backup.get("created") is not False or \
            backup.get("dependencies") != [parent["key"]]:
        raise ValueError("The automated-backup intent is invalid.")
    try:
        evidence = json.loads(parent["creation_identity"])
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("RDS instance receipt is invalid.") from exc
    if not isinstance(evidence, dict) or not evidence.get("dbi_resource_id"):
        return None
    handler = executor.handler_for(AUTOMATED_BACKUP)
    receipt = handler.record_for_instance(parent["id"], parent["creation_identity"], parent["ownership_tags"])
    if not isinstance(receipt, CreatedResource) or not receipt.resource_id or not receipt.identity:
        raise ValueError("Automated-backup intent is incomplete.")
    if any(item.get("id") == receipt.resource_id for item in manifest["resources"]):
        raise ValueError("Automated-backup ID conflicts with an existing resource.")
    backup.update(id=receipt.resource_id, name=receipt.resource_id, status="UNVERIFIED",
                  created=True, creation_identity=receipt.identity)
    manifests.save(root, manifest)
    return backup


def create(session, root: Path, kinds: list[str], tags: dict[str, str], dry_run: bool,
           plan: list[CreateSpec] | None, config: dict | None) -> str | None:
    ordered = executor.ordered_plan(plan if plan is not None else executor.plan_for_types(kinds, []))
    selected = [item.kind for item in ordered if item.kind in KINDS]
    if len(selected) != 1 or Counter(item.kind for item in ordered) != Counter(kinds):
        raise ValueError("Select exactly one complete RDS plan.")
    kind = selected[0]
    _validate_graph(ordered, kind)
    validate_config(kind, config)
    if tags:
        parse_changes([f"{k}={v}" for k, v in tags.items()], [])
    _validate_tags(tags)
    for item in ordered:
        executor.handler_for(item.kind)
    if kind == "rds-db-instance":
        executor.handler_for(AUTOMATED_BACKUP)
    identity = executor.guard(session)
    print(f"Account: {identity['Account']}\nARN: {identity['Arn']}\nRegion: {session.region_name}")
    if dry_run:
        return None
    from .handlers.rds import verify_service_linked_role, validate_rds_bundle_tags
    verify_service_linked_role(session)
    password = config.get("master_password") if kind == "rds-db-instance" else None
    if kind == "rds-db-instance" and not password:
        raise ValueError("An ephemeral RDS master password is required.")
    safe_config = {key: value for key, value in config.items() if key != "master_password"}
    instance_config = {key: value for key, value in safe_config.items()
                       if key != "accept_subnet_group_name_race"}
    prerequisites = executor.handler_for(kind).preflight(session, instance_config, password) \
        if kind == "rds-db-instance" else None
    if kind == "rds-db-instance" and (
            not isinstance(prerequisites, dict) or set(prerequisites) != {"KmsKeyId", "StorageType"} or
            prerequisites.get("StorageType") != "gp2" or
            not isinstance(prerequisites.get("KmsKeyId"), str) or
            not prerequisites["KmsKeyId"].startswith(
                f"arn:aws:kms:{session.region_name}:{identity['Account']}:key/") or
            prerequisites["KmsKeyId"].endswith("/")):
        raise ValueError("RDS external KMS and storage prerequisite evidence is invalid.")
    source = _source(session, root, safe_config)[1] if kind == "rds-db-snapshot" else None
    zones = executor.ApplicationLoadBalancerHandler.availability_zones(session) if kind == "rds-db-instance" else []
    if kind == "rds-db-instance" and (len(zones) < 2 or zones[0] == zones[1]):
        raise ValueError("Two distinct available zones are required.")
    run_id = str(uuid.uuid4())
    owner = {"team": "omnitrix", "managed-by": "aws-resource-tool",
             "created-by": getpass.getuser(), "run-id": run_id}
    _validate_tags({**tags, **owner})
    merged_tags = {**tags, **owner}
    tag_sets = {"rds": merged_tags}
    if kind == "rds-db-instance":
        tag_sets["network"] = {**merged_tags, "Name": "aws-resource-" + "0" * 36}
    validate_rds_bundle_tags(tag_sets)
    manifest = {"run_id": run_id, "account": identity["Account"], "region": session.region_name,
                "caller_arn": identity["Arn"], "created_at": executor.now(), "resources": []}
    parent = next(item for item in ordered if item.kind == kind)
    ordinal = 0
    for item in ordered:
        record = {"key": item.key, "id": None, "name": f"aws-resource-{uuid.uuid4()}",
                  "type": item.kind, "status": "PLANNED", "created": False,
                  "dependencies": list(item.dependencies), "ownership_tags": owner.copy(),
                  "created_at": executor.now()}
        if item is parent:
            record["bundle_config"] = safe_config.copy()
            if prerequisites is not None:
                record["external_prerequisites"] = prerequisites.copy()
        else:
            record["managed_parent"] = parent.key
            if item.kind == "subnet":
                record["availability_zone"] = zones[ordinal]
                record["cidr_block"] = f"10.0.{ordinal + 1}.0/24"
                ordinal += 1
        manifest["resources"].append(record)
    if kind == "rds-db-instance":
        backup_key = str(uuid.uuid4())
        parent_record = next(item for item in manifest["resources"] if item["key"] == parent.key)
        parent_record["automated_backup_key"] = backup_key
        manifest["resources"].append({
            "key": backup_key, "id": None, "name": "RDS automated backup",
            "type": AUTOMATED_BACKUP, "status": "PLANNED", "created": False,
            "dependencies": [parent.key], "automated_backup": True, "managed_parent": parent.key,
            "ownership_tags": owner.copy(), "created_at": executor.now(),
        })
    manifests.save(root, manifest)
    print(f"Run ID: {run_id}")
    by_key = {item["key"]: item for item in manifest["resources"]}
    for record in [item for item in manifest["resources"] if not item.get("automated_backup")]:
        for key in record["dependencies"]:
            executor.verify(session, manifest, by_key[key])
        deps = {key: Dependency(by_key[key]["type"], by_key[key]["id"]) for key in record["dependencies"]}
        handler = executor.handler_for(record["type"])
        executor.guard(session)
        verify_service_linked_role(session)
        if record["type"] == "rds-db-snapshot":
            source = _source(session, root, safe_config)[1]
        record["status"] = "CREATING"
        if record["type"] == "rds-db-instance":
            backup = next(item for item in manifest["resources"]
                          if item["key"] == record["automated_backup_key"])
            backup["status"] = "CREATING"
        manifests.save(root, manifest)
        if record["type"] == "subnet":
            receipt = handler.create_in_zone(session, record["name"], {**tags, **owner}, deps,
                                             record["availability_zone"], record["cidr_block"])
        elif record["type"] == "rds-db-instance":
            instance_deps = {k: v for k, v in deps.items() if v.kind in (SUBNET_GROUP, "security-group")}
            receipt = handler.create_configured(session, record["name"], {**tags, **owner},
                                                instance_deps, instance_config, run_id, password, prerequisites)
        elif record["type"] == SUBNET_GROUP:
            receipt = handler.create_configured(session, record["name"], {**tags, **owner}, deps,
                {"accept_subnet_group_name_race": safe_config["accept_subnet_group_name_race"]})
        elif record["type"] == "rds-db-snapshot":
            receipt = handler.create_from_tracked_instance(session, record["name"], {**tags, **owner},
                                                           source["id"], source["creation_identity"])
        else:
            receipt = handler.create(session, record["name"], {**tags, **owner}, deps)
        _receipt(root, manifest, record, receipt)
        if record["type"] in (*KINDS, SUBNET_GROUP) and record["id"] != record["name"]:
            raise ValueError("RDS creation returned a different identifier; manual investigation required.")
        if record["type"] == "rds-db-instance":
            _record_backup(root, manifest, record)
        initialize = getattr(handler, "initialize", None)
        if initialize is not None:
            actual = handler.read_tags(session, record["id"])
            if any(actual.get(key) != value for key, value in owner.items()):
                raise ValueError("Ownership changed before network initialization.")
            executor.guard(session)
            verify_service_linked_role(session)
            initialize(session, record["id"], record["creation_identity"], deps)
            record["initialized"] = True
            manifests.save(root, manifest)
        if record["type"] in KINDS:
            handler.wait_until_available(session, record["id"], timeout_seconds=300)
        capture = getattr(handler, "capture_identity", None)
        if capture:
            record["creation_identity"] = capture(session, record["id"], record["creation_identity"])
            manifests.save(root, manifest)
        executor.verify(session, manifest, record, statuses=("UNVERIFIED",))
        if record["type"] == "rds-db-instance":
            backup = _record_backup(root, manifest, record)
            if backup is None:
                raise ValueError("Automated-backup DbiResourceId is not yet available.")
            _activate_backup(session, root, manifest, record, backup)
        record["status"] = "ACTIVE"
        manifests.save(root, manifest)
    return run_id


def _evidence(session, manifest: dict, resource: dict) -> None:
    if executor.guard(session).get("Account") != manifest.get("account") or \
            session.region_name != manifest.get("region"):
        raise ValueError("RDS manifest account or region does not match.")
    owner = resource.get("ownership_tags")
    if resource.get("created") is not True or not resource.get("id") or not resource.get("creation_identity") or \
            not isinstance(owner, dict) or owner.get("run-id") != manifest.get("run_id") or \
            owner.get("team") != "omnitrix" or owner.get("managed-by") != "aws-resource-tool" or \
            not owner.get("created-by") or resource.get("base") is not None or "aws-resource-base" in owner:
        raise ValueError("RDS creation or ownership evidence is missing.")


def _activate_backup(session, root: Path, manifest: dict, parent: dict, backup: dict) -> None:
    handler = executor.handler_for(AUTOMATED_BACKUP)
    _evidence(session, manifest, backup)
    handler.wait_until_available(session, backup["id"], timeout_seconds=300)
    backup["creation_identity"] = handler.capture_identity(
        session, backup["id"], backup["creation_identity"], parent["creation_identity"])
    manifests.save(root, manifest)
    _backup_link(parent, backup)
    if not handler.matches_identity(session, backup["id"], backup["creation_identity"]):
        raise ValueError("Automated-backup generation could not be verified.")
    backup["status"] = "ACTIVE"
    manifests.save(root, manifest)


def _backup_link(parent: dict, backup: dict) -> None:
    try:
        source = json.loads(parent["creation_identity"])
        evidence = json.loads(backup["creation_identity"])
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("RDS automated-backup source evidence is invalid.") from exc
    if not isinstance(source, dict) or not isinstance(evidence, dict) or \
            not source.get("arn") or not source.get("instance_create_time") or \
            type(source.get("backup_retention_period")) is not int or \
            not 1 <= source["backup_retention_period"] <= 35 or \
            backup.get("id") != source.get("dbi_resource_id") or \
            evidence.get("dbi_resource_id") != backup.get("id") or \
            evidence.get("source_instance_id") != parent.get("id") or \
            evidence.get("source_instance_arn") != source.get("arn") or \
            evidence.get("source_instance_create_time") != source.get("instance_create_time") or \
            evidence.get("backup_retention_period") != source.get("backup_retention_period") or \
            evidence.get("verified") is not True:
        raise ValueError("RDS automated-backup source identity does not match the recorded parent.")


def _select(session, manifest: dict, resources: list[dict], operation: str) -> list[dict]:
    by_key = {item["key"]: item for item in manifest["resources"]}
    keys = [item.get("key") for item in resources]
    if len(set(keys)) != len(keys) or any(key not in by_key for key in keys):
        raise ValueError("RDS selection is not uniquely tracked.")
    selected = set(keys)
    roots = [item for item in manifest["resources"] if item["type"] in KINDS and not item.get("managed_parent")]
    if len(roots) != 1:
        raise ValueError("RDS manifest must contain one root.")
    parent = roots[0]
    config = parent.get("bundle_config")
    if not isinstance(config, dict) or any(config.get(key) is not True for key in RISK_KEYS) or \
            (parent["type"] == "rds-db-instance" and config.get("accept_subnet_group_name_race") is not True):
        raise ValueError("Recorded RDS cost and name-race approvals are missing.")
    children = [item for item in manifest["resources"] if item.get("managed_parent") == parent["key"]]
    regular = [item for item in children if not item.get("final_snapshot") and not item.get("automated_backup")]
    graph = [CreateSpec(item["key"], item["type"], tuple(item["dependencies"]))
             for item in [*regular, parent]]
    _validate_graph(executor.ordered_plan(graph), parent["type"])
    finals = [item for item in children if item.get("final_snapshot")]
    if len(finals) > 1 or any(item["type"] != "rds-db-snapshot" or item["dependencies"] for item in finals):
        raise ValueError("Invalid recorded final snapshot graph.")
    backups = [item for item in children if item.get("automated_backup")]
    if len(backups) > 1 or any(item["type"] != AUTOMATED_BACKUP or item["dependencies"] != [parent["key"]] or
                               item.get("ownership_tags") != parent.get("ownership_tags")
                               for item in backups) or \
            (backups and parent.get("automated_backup_key") != backups[0]["key"]):
        raise ValueError("Invalid recorded RDS automated-backup graph.")
    if backups and backups[0]["status"] not in ("PLANNED", "CANCELLED", "UNVERIFIED", "CREATING"):
        _backup_link(parent, backups[0])
    if parent["type"] == "rds-db-instance" and parent["status"] not in ("PLANNED", "CANCELLED", "CREATING") and \
            len(backups) != 1:
        raise ValueError("Tracked automated-backup child is missing.")
    if parent["type"] == "rds-db-snapshot" and children:
        raise ValueError("A standalone snapshot cannot have managed children.")
    if any(item.get("managed_parent") and item["key"] in selected and parent["key"] not in selected
           for item in children):
        raise ValueError("Managed RDS children cannot be selected independently.")
    if parent["key"] in selected and any(item["key"] not in selected and
            item["status"] not in ("DELETED", "CANCELLED") and not item.get("final_snapshot")
            for item in children):
        raise ValueError("Select the complete RDS managed bundle.")
    if any(item["key"] not in {parent["key"], *(child["key"] for child in children)}
           for item in manifest["resources"]):
        raise ValueError("Unrelated resources in an RDS run require manual review.")
    for item in [parent, *children]:
        status = item["status"]
        if status == "CANCELLED":
            if item.get("created") is not False or item.get("id") is not None:
                raise ValueError("Cancelled RDS creation has uncertain evidence.")
        elif status == "DELETED":
            _evidence(session, manifest, item)
        elif status in ("DELETE_PENDING", "BUNDLE_CLEANUP_PENDING"):
            _evidence(session, manifest, item)
            if operation != "delete" or item.get("delete_verified") is not True or \
                    item.get("delete_acknowledged") is not True:
                raise ValueError("RDS deletion outcome is uncertain; manual investigation required.")
        elif status == "CREATING" and item.get("final_snapshot") and \
                parent.get("delete_acknowledged") is True and operation == "delete":
            pass
        elif status == "ACTIVE" and item.get("automated_backup"):
            _evidence(session, manifest, item)
            if not executor.handler_for(AUTOMATED_BACKUP).matches_identity(
                    session, item["id"], item["creation_identity"]):
                raise ValueError("RDS automated-backup identity changed.")
        elif status == "ACTIVE":
            executor.verify(session, manifest, item)
        else:
            raise ValueError("RDS creation or mutation is pending; recover before changing it.")
    return [parent, *children]


def _exists_checked(session, manifest: dict, item: dict) -> bool:
    _evidence(session, manifest, item)
    handler = executor.handler_for(item["type"])
    if not handler.exists(session, item["id"]):
        return False
    matcher = getattr(handler, "matches_deletion_identity", handler.matches_identity)
    if not matcher(session, item["id"], item["creation_identity"]):
        raise ValueError("RDS deletion identity changed; cleanup is blocked.")
    actual = handler.read_tags(session, item["id"])
    if item.get("automated_backup"):
        mismatch = any(key in actual and actual[key] != value for key, value in item["ownership_tags"].items())
    else:
        mismatch = any(actual.get(key) != value for key, value in item["ownership_tags"].items())
    if mismatch:
        raise ValueError("RDS deletion ownership changed; cleanup is blocked.")
    return True


def _wait_absent(session, manifest: dict, item: dict) -> None:
    deadline = executor.monotonic() + 300
    observations = 0
    while observations < 2:
        if _exists_checked(session, manifest, item):
            observations = 0
        else:
            observations += 1
            if observations == 2:
                return
        remaining = deadline - executor.monotonic()
        if remaining <= 0:
            raise ValueError("RDS deletion remains pending; bounded wait expired.")
        executor.sleep(min(10, remaining))


def _delete_record(session, root: Path, manifest: dict, item: dict) -> None:
    from .handlers.rds import verify_service_linked_role
    if item["status"] == "CANCELLED":
        return
    if item["status"] == "DELETED":
        if _exists_checked(session, manifest, item):
            raise ValueError("A deleted RDS child reappeared.")
        return
    if item["status"] == "ACTIVE":
        executor.verify(session, manifest, item)
        verify_service_linked_role(session)
        item.update(status="DELETE_PENDING", delete_verified=True)
        manifests.save(root, manifest)
        executor.handler_for(item["type"]).delete(session, item["id"])
        item["delete_acknowledged"] = True
        manifests.save(root, manifest)
    if item["status"] != "DELETE_PENDING" or item.get("delete_acknowledged") is not True:
        raise ValueError("RDS deletion acknowledgement is missing; do not retry.")
    _wait_absent(session, manifest, item)
    item.update(status="DELETED", deleted_at=executor.now())
    manifests.save(root, manifest)


def _final_snapshot(session, root: Path, manifest: dict, parent: dict, backup: dict) -> dict:
    from .handlers.rds import verify_service_linked_role
    handler = executor.handler_for("rds-db-snapshot")
    finals = [item for item in manifest["resources"]
              if item.get("managed_parent") == parent["key"] and item.get("final_snapshot")]
    if not finals:
        executor.verify(session, manifest, parent)
        if parent.get("bundle_config", {}).get("DeletionProtection") is not False:
            raise ValueError("Deletion protection is enabled; it will never be disabled by this tool.")
        name = f"aws-resource-final-{uuid.uuid4()}"
        if handler.exists(session, name):
            raise ValueError("Final snapshot name already exists; refusing adoption.")
        final = {"key": str(uuid.uuid4()), "id": None, "name": name, "type": "rds-db-snapshot",
                 "status": "CREATING", "created": False, "dependencies": [], "final_snapshot": True,
                 "managed_parent": parent["key"], "ownership_tags": parent["ownership_tags"].copy(),
                 "created_at": executor.now()}
        manifest["resources"].append(final)
        parent.update(status="DELETE_PENDING", delete_verified=True, final_snapshot_key=final["key"],
                      final_snapshot_identifier=name)
        backup.update(status="DELETE_PENDING", delete_verified=True)
        manifests.save(root, manifest)
        verify_service_linked_role(session)
        ack = executor.handler_for("rds-db-instance").delete_with_final_snapshot(
            session, parent["id"], parent["creation_identity"], name, backup["creation_identity"])
        if not isinstance(ack, dict) or ack.get("DBInstanceIdentifier") != parent["id"] or \
                ack.get("FinalDBSnapshotIdentifier") != name or not ack.get("DBInstanceArn") or \
                ack.get("DbiResourceId") != backup["id"] or ack.get("DBInstanceStatus") != "deleting":
            raise ValueError("RDS deletion response was incomplete; manual investigation required.")
        parent["delete_receipt"] = ack
        parent["delete_acknowledged"] = True
        backup["delete_acknowledged"] = True
        manifests.save(root, manifest)
    else:
        final = finals[0]
    ack = parent.get("delete_receipt")
    if parent.get("delete_acknowledged") is not True or parent.get("delete_verified") is not True or \
            parent.get("final_snapshot_key") != final["key"] or \
            parent.get("final_snapshot_identifier") != final["name"] or \
            final.get("ownership_tags") != parent.get("ownership_tags") or \
            (final.get("id") is not None and final["id"] != final["name"]) or \
            not isinstance(ack, dict) or ack.get("DBInstanceIdentifier") != parent.get("id") or \
            ack.get("FinalDBSnapshotIdentifier") != final["name"] or \
            ack.get("DbiResourceId") != backup["id"] or \
            ack.get("DBInstanceStatus") != "deleting" or not ack.get("DBInstanceArn"):
        raise ValueError("Final snapshot creation outcome is uncertain; manual investigation required.")
    if final["status"] == "CREATING":
        deadline = executor.monotonic() + 300
        while not handler.exists(session, final["name"]) or handler.state(session, final["name"]) != "available":
            remaining = deadline - executor.monotonic()
            if remaining <= 0:
                raise ValueError("Final snapshot remains pending; bounded wait expired.")
            executor.sleep(min(10, remaining))
        receipt = handler.capture_final_snapshot(
            session, final["name"], parent["id"], parent["creation_identity"], parent["delete_receipt"],
            parent["ownership_tags"])
        _receipt(root, manifest, final, receipt)
        executor.verify(session, manifest, final, statuses=("UNVERIFIED",))
        final["status"] = "ACTIVE"
        manifests.save(root, manifest)
    elif final["status"] == "UNVERIFIED":
        executor.verify(session, manifest, final, statuses=("UNVERIFIED",))
        final["status"] = "ACTIVE"
        manifests.save(root, manifest)
    return final


def change(session, root: Path, manifest: dict, resources: list[dict],
           operation: str, changes: dict[str, str | None] | None, dry_run: bool) -> None:
    from .handlers.rds import verify_service_linked_role, validate_rds_tag_batch
    if operation == "tag":
        _validate_tags(changes)
    manifest = manifests.load(root, manifest["run_id"])
    items = _select(session, manifest, resources, operation)
    if operation == "tag" and any(item.get("automated_backup") for item in items):
        print("Generated RDS automated-backup tags are not updated or verified by this operation.")
        items = [item for item in items if not item.get("automated_backup")]
    if dry_run:
        return
    if operation == "tag":
        if any(item["status"] != "ACTIVE" for item in items):
            raise ValueError("RDS tag operation requires active resources.")
        expected = validate_rds_tag_batch({
            item["key"]: executor.handler_for(item["type"]).read_tags(session, item["id"])
            for item in items
        }, changes)
        for item in items:
            handler = executor.verify(session, manifest, item)
            verify_service_linked_role(session)
            item.update(status="TAG_PENDING", pending_tags=changes)
            manifests.save(root, manifest)
            handler.update_tags(session, item["id"], changes)
            executor.verify(session, manifest, item, statuses=("TAG_PENDING",))
            actual = handler.read_tags(session, item["id"])
            if actual != expected[item["key"]]:
                raise ValueError("RDS tag readback is pending.")
            item["status"] = "ACTIVE"
            del item["pending_tags"]
            manifests.save(root, manifest)
        return
    parent = items[0]
    if parent["type"] == "rds-db-snapshot":
        _delete_record(session, root, manifest, parent)
        return
    if parent["status"] != "CANCELLED":
        if parent["status"] == "DELETED":
            if _exists_checked(session, manifest, parent):
                raise ValueError("Deleted RDS instance reappeared.")
        else:
            backup = next((item for item in items[1:] if item.get("automated_backup")), None)
            if backup is None:
                raise ValueError("Tracked automated-backup child is missing.")
            final = _final_snapshot(session, root, manifest, parent, backup)
            _wait_absent(session, manifest, parent)
            parent["status"] = "BUNDLE_CLEANUP_PENDING"
            manifests.save(root, manifest)
            _delete_record(session, root, manifest, final)
            if backup["status"] != "DELETED":
                if backup["status"] != "DELETE_PENDING" or backup.get("delete_acknowledged") is not True:
                    raise ValueError("Automated-backup deletion acknowledgement is missing.")
                _wait_absent(session, manifest, backup)
                backup.update(status="DELETED", deleted_at=executor.now())
                manifests.save(root, manifest)
    rank = {SUBNET_GROUP: 0, "security-group": 1, "subnet": 2, "vpc": 3}
    for item in sorted((item for item in items[1:]
                        if not item.get("final_snapshot") and not item.get("automated_backup")),
                       key=lambda item: rank[item["type"]]):
        if parent["status"] != "CANCELLED" and _exists_checked(session, manifest, parent):
            raise ValueError("RDS instance reappeared; network cleanup is blocked.")
        _delete_record(session, root, manifest, item)
    if parent["status"] != "CANCELLED" and parent["status"] != "DELETED":
        children = [item for item in manifest["resources"] if item.get("managed_parent") == parent["key"]]
        if any(item["status"] not in ("DELETED", "CANCELLED") for item in children):
            raise ValueError("RDS bundle cleanup is incomplete.")
        for item in children:
            if item["status"] == "DELETED" and _exists_checked(session, manifest, item):
                raise ValueError("RDS child reappeared before bundle completion.")
        if _exists_checked(session, manifest, parent):
            raise ValueError("RDS instance reappeared before bundle completion.")
        parent.update(status="DELETED", deleted_at=executor.now())
        manifests.save(root, manifest)


def recover(session, root: Path, manifest: dict) -> tuple[list[str], bool]:
    if executor.guard(session).get("Account") != manifest.get("account") or \
            session.region_name != manifest.get("region"):
        raise ValueError("RDS manifest account or region does not match.")
    results = []
    unresolved = False
    by_key = {item["key"]: item for item in manifest["resources"]}
    for item in manifest["resources"]:
        status = item["status"]
        label = item.get("id") or item["key"]
        if status == "PLANNED":
            item["status"] = "CANCELLED"
            manifests.save(root, manifest)
            results.append(f"{label}: cancelled unstarted operation")
        elif status == "CREATING":
            parent = by_key.get(item.get("managed_parent"))
            if item.get("final_snapshot") and parent and parent.get("delete_acknowledged") is True:
                results.append(f"{label}: final snapshot pending; repeat confirmed cleanup")
            else:
                results.append(f"{label}: uncertain creation; manual investigation required")
            unresolved = True
        elif status == "UNVERIFIED":
            try:
                if item["type"] in (*KINDS, SUBNET_GROUP) and item["id"] != item["name"]:
                    raise ValueError("RDS creation identifier mismatch.")
                for key in item["dependencies"]:
                    executor.verify(session, manifest, by_key[key])
                handler = executor.handler_for(item["type"])
                if callable(getattr(handler, "initialize", None)) and item.get("initialized") is not True:
                    raise ValueError("Network initialization was not checkpointed.")
                if item["type"] in KINDS:
                    if handler.state(session, item["id"]) != "available":
                        raise ValueError("RDS resource not yet available.")
                capture = getattr(handler, "capture_identity", None)
                if capture:
                    item["creation_identity"] = capture(session, item["id"], item["creation_identity"])
                    manifests.save(root, manifest)
                executor.verify(session, manifest, item, statuses=("UNVERIFIED",))
                if item["type"] == "rds-db-instance":
                    backup = _record_backup(root, manifest, item)
                    if backup is None:
                        raise ValueError("Automated-backup DbiResourceId is not available.")
                    _activate_backup(session, root, manifest, item, backup)
                item["status"] = "ACTIVE"
                manifests.save(root, manifest)
                results.append(f"{label}: creation verified")
            except (ValueError, KeyError):
                results.append(f"{label}: creation remains unverified")
                unresolved = True
        elif status == "TAG_PENDING":
            try:
                handler = executor.verify(session, manifest, item, statuses=("TAG_PENDING",))
                actual = handler.read_tags(session, item["id"])
                changes = item["pending_tags"]
                if any((key in actual if value is None else actual.get(key) != value)
                       for key, value in changes.items()):
                    raise ValueError("Tag changes do not match.")
                item["status"] = "ACTIVE"
                del item["pending_tags"]
                manifests.save(root, manifest)
                results.append(f"{label}: tag changes verified")
            except (ValueError, KeyError):
                results.append(f"{label}: tag outcome unverified")
                unresolved = True
        elif status in ("DELETE_PENDING", "BUNDLE_CLEANUP_PENDING"):
            results.append(f"{label}: deletion pending; repeat confirmed cleanup after review"
                           if item.get("delete_acknowledged") is True
                           else f"{label}: deletion outcome unknown; manual investigation required")
            unresolved = True
    return results, unresolved
