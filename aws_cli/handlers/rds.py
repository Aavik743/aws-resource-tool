"""Offline-safe primitives for private RDS instances, snapshots, and backup tracking."""

import json
import re
from datetime import datetime
from time import monotonic, sleep
from urllib.parse import unquote

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from ..models import CreatedResource, Dependency

_RETRIES = Config(retries={"total_max_attempts": 1})
_ACCOUNT = "325880643273"
_ROLE_NAME = "AWSServiceRoleForRDS"
_ROLE_PATH = "/aws-service-role/rds.amazonaws.com/"
_RDS_TRUST = "rds.amazonaws.com"
_OWNER_KEYS = {"team", "managed-by", "created-by", "run-id"}
_IDENTIFIER = re.compile(r"[a-z][a-z0-9-]*\Z")
_POSTGRES_USERNAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,15}\Z")
_KMS_KEY_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z")
_RDS_KMS_ALIAS = "alias/aws/rds"
_MAX_KMS_ALIAS_PAGES = 100
_MAX_ORDERABLE_OPTION_PAGES = 20
_ORDERABLE_PAGE_SIZE = 1000
_NOT_FOUND = {
    "instance": {"DBInstanceNotFound", "DBInstanceNotFoundFault"},
    "snapshot": {"DBSnapshotNotFound", "DBSnapshotNotFoundFault"},
    "subnet_group": {"DBSubnetGroupNotFoundFault"},
}
_INSTANCE_CONFIG = {
    "Engine", "EngineVersion", "DBInstanceClass", "AllocatedStorage",
    "MasterUsername", "DeletionProtection", "BackupRetentionPeriod",
    "MultiAZ", "PubliclyAccessible", "StorageEncrypted",
    "accept_cost", "accept_name_race",
}


def _client(session):
    return session.client("rds", config=_RETRIES)


def _validate_instance_config(config: dict) -> dict:
    if not isinstance(config, dict) or set(config) != _INSTANCE_CONFIG or \
            config.get("accept_cost") is not True or \
            config.get("accept_name_race") is not True:
        raise ValueError("RDS requires explicit cost and name-race acceptance and exact configuration.")
    if config.get("Engine") != "postgres":
        raise ValueError("Only the PostgreSQL RDS engine is supported.")
    for key in ("EngineVersion", "DBInstanceClass"):
        _text(config.get(key), key)
    username = config.get("MasterUsername")
    if not isinstance(username, str) or _POSTGRES_USERNAME.fullmatch(username) is None or \
            username.lower() in {"rdsadmin", "rdsrepladmin", "rdsproxyadmin"}:
        raise ValueError("PostgreSQL master username is invalid.")
    if type(config.get("AllocatedStorage")) is not int or \
            not 20 <= config["AllocatedStorage"] <= 65536 or \
            type(config.get("BackupRetentionPeriod")) is not int or \
            not 1 <= config["BackupRetentionPeriod"] <= 35 or \
            type(config.get("MultiAZ")) is not bool or \
            type(config.get("DeletionProtection")) is not bool or \
            config.get("PubliclyAccessible") is not False or \
            config.get("StorageEncrypted") is not True:
        raise ValueError("RDS storage, network, encryption, or retained-backup settings are invalid.")
    return dict(config)


def _validate_postgres_password(password: str) -> None:
    if not isinstance(password, str) or not 8 <= len(password) <= 128 or any(
            ord(char) < 33 or ord(char) > 126 or char in "/'\"@"
            for char in password):
        raise ValueError("An ephemeral PostgreSQL master password is invalid.")


def _existing_rds_kms_key_arn(session) -> str:
    kms = session.client("kms", config=_RETRIES)
    region = getattr(session, "region_name", None)
    if not isinstance(region, str) or not region:
        raise ValueError("The AWS region is required to verify the existing RDS KMS key.")
    marker = None
    seen_markers = set()
    matches = []
    for _ in range(_MAX_KMS_ALIAS_PAGES):
        request = {"Limit": 100}
        if marker is not None:
            request["Marker"] = marker
        try:
            response = kms.list_aliases(**request)
        except (ClientError, BotoCoreError):
            raise ValueError("The existing AWS-managed RDS KMS alias could not be listed.") from None
        aliases = response.get("Aliases")
        truncated = response.get("Truncated")
        if not isinstance(aliases, list) or type(truncated) is not bool or any(
                not isinstance(item, dict) for item in aliases):
            raise ValueError("The existing AWS-managed RDS KMS alias could not be verified.")
        matches.extend(item for item in aliases if item.get("AliasName") == _RDS_KMS_ALIAS)
        if not truncated:
            if response.get("NextMarker") not in (None, ""):
                raise ValueError("KMS alias pagination is incomplete.")
            break
        next_marker = response.get("NextMarker")
        if not isinstance(next_marker, str) or not next_marker or next_marker in seen_markers:
            raise ValueError("KMS alias pagination is incomplete or repeated.")
        seen_markers.add(next_marker)
        marker = next_marker
    else:
        raise ValueError("KMS alias listing exceeded its bounded page limit.")

    if len(matches) != 1:
        raise ValueError("Exactly one existing AWS-managed RDS KMS alias is required.")
    target_key_id = matches[0].get("TargetKeyId")
    if not isinstance(target_key_id, str) or _KMS_KEY_ID.fullmatch(target_key_id) is None:
        raise ValueError("The existing AWS-managed RDS KMS alias has no concrete key target.")
    try:
        metadata = kms.describe_key(KeyId=target_key_id).get("KeyMetadata")
    except (ClientError, BotoCoreError):
        raise ValueError("The existing AWS-managed RDS KMS key could not be described.") from None
    key_id_pattern = _KMS_KEY_ID.pattern.removesuffix(r"\Z")
    expected_arn = re.compile(
        rf"arn:aws:kms:{re.escape(region)}:{_ACCOUNT}:key/{key_id_pattern}"
    )
    if not isinstance(metadata, dict) or \
            metadata.get("KeyId") != target_key_id or \
            metadata.get("AWSAccountId") != _ACCOUNT or \
            expected_arn.fullmatch(metadata.get("Arn", "")) is None or \
            metadata.get("Enabled") is not True or \
            metadata.get("KeyState") != "Enabled" or \
            metadata.get("KeyManager") != "AWS" or \
            metadata.get("KeySpec") != "SYMMETRIC_DEFAULT" or \
            metadata.get("KeyUsage") != "ENCRYPT_DECRYPT" or \
            metadata.get("Origin") != "AWS_KMS":
        raise ValueError("The existing AWS-managed RDS KMS key is not enabled and usable.")
    return metadata["Arn"]


def _validate_kms_prerequisites(session, prerequisites: dict[str, str]) -> str:
    if not isinstance(prerequisites, dict) or \
            set(prerequisites) != {"KmsKeyId", "StorageType"} or \
            prerequisites.get("StorageType") != "gp2":
        raise ValueError("Verified RDS KMS and gp2 prerequisites are required.")
    region = getattr(session, "region_name", None)
    if not isinstance(region, str) or not region:
        raise ValueError("The AWS region is required to use the verified RDS KMS key.")
    key_id_pattern = _KMS_KEY_ID.pattern.removesuffix(r"\Z")
    arn_pattern = re.compile(
        rf"arn:aws:kms:{re.escape(region)}:{_ACCOUNT}:key/{key_id_pattern}"
    )
    key_arn = prerequisites.get("KmsKeyId")
    if not isinstance(key_arn, str) or arn_pattern.fullmatch(key_arn) is None:
        raise ValueError("The verified RDS KMS key ARN does not match this account and region.")
    return key_arn


def _validate_orderable_instance(session, config: dict) -> None:
    marker = None
    seen_markers = set()
    for _ in range(_MAX_ORDERABLE_OPTION_PAGES):
        request = {
            "Engine": "postgres",
            "EngineVersion": config["EngineVersion"],
            "DBInstanceClass": config["DBInstanceClass"],
            "Vpc": True,
            "MaxRecords": _ORDERABLE_PAGE_SIZE,
        }
        if marker is not None:
            request["Marker"] = marker
        try:
            response = _client(session).describe_orderable_db_instance_options(**request)
        except (ClientError, BotoCoreError):
            raise ValueError("The requested PostgreSQL instance configuration is unavailable.") from None
        options = response.get("OrderableDBInstanceOptions")
        if not isinstance(options, list) or any(not isinstance(item, dict) for item in options):
            raise ValueError("RDS orderable-option evidence is incomplete.")
        for option in options:
            if option.get("Engine") != "postgres" or \
                    option.get("EngineVersion") != config["EngineVersion"] or \
                    option.get("DBInstanceClass") != config["DBInstanceClass"] or \
                    option.get("StorageType") != "gp2":
                continue
            minimum = option.get("MinStorageSize")
            maximum = option.get("MaxStorageSize")
            if option.get("Vpc") is not True or \
                    option.get("SupportsStorageEncryption") is not True or \
                    (config["MultiAZ"] and option.get("MultiAZCapable") is not True) or \
                    type(minimum) is not int or type(maximum) is not int or \
                    not minimum <= config["AllocatedStorage"] <= maximum:
                raise ValueError("The requested PostgreSQL gp2 option failed safety checks.")
            return
        marker = response.get("Marker")
        if marker is None or marker == "":
            raise ValueError("The requested PostgreSQL gp2 configuration is not orderable.")
        if not isinstance(marker, str) or marker in seen_markers:
            raise ValueError("RDS orderable-option pagination is incomplete or repeated.")
        seen_markers.add(marker)
    raise ValueError("RDS orderable-option listing exceeded its bounded page limit.")


def _text(value, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} is required.")
    return value


def _identifier(value: str, label: str, maximum: int = 63) -> str:
    value = _text(value, label)
    if len(value) > maximum or _IDENTIFIER.fullmatch(value) is None or \
            value.endswith("-") or "--" in value:
        raise ValueError(f"{label} is invalid.")
    return value


def _json_value(value):
    if hasattr(value, "isoformat"):
        return value.isoformat()
    raise TypeError("RDS response contains an unsupported identity value.")


def _encode(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=_json_value)


def _identity(value: str) -> dict:
    try:
        parsed = json.loads(value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("RDS creation identity is invalid.") from exc
    if not isinstance(parsed, dict):
        raise ValueError("RDS creation identity is invalid.")
    return parsed


def _tags(values) -> dict[str, str]:
    if not isinstance(values, list):
        raise ValueError("RDS tags could not be verified.")
    result = {}
    for tag in values:
        if not isinstance(tag, dict) or not isinstance(tag.get("Key"), str) or \
                not isinstance(tag.get("Value"), str) or tag["Key"] in result:
            raise ValueError("RDS tags could not be verified.")
        result[tag["Key"]] = tag["Value"]
    return result


def _tag_list(tags: dict[str, str]) -> list[dict[str, str]]:
    if not isinstance(tags, dict) or any(
            not isinstance(key, str) or not key or len(key) > 128 or
            not isinstance(value, str) or len(value) > 256
            for key, value in tags.items()) or len(tags) > 50:
        raise ValueError("RDS tags are invalid.")
    if any("password" in key.lower() or "secret" in key.lower()
           for key in tags):
        raise ValueError("Credentials and secrets must not be stored in RDS tags.")
    _validate_owner_tags(tags)
    return [{"Key": key, "Value": value} for key, value in sorted(tags.items())]


def _validate_owner_tags(tags: dict[str, str]) -> dict[str, str]:
    if not isinstance(tags, dict) or not _OWNER_KEYS.issubset(tags) or \
            tags.get("team") != "omnitrix" or \
            tags.get("managed-by") != "aws-resource-tool" or \
            not tags.get("created-by") or not tags.get("run-id"):
        raise ValueError("RDS creation requires complete tool ownership tags.")
    return {key: tags[key] for key in _OWNER_KEYS}


def _verify_owner_tags(observed: dict[str, str], expected_tags: dict[str, str]) -> None:
    expected = _validate_owner_tags(expected_tags)
    if any(observed.get(key) != value for key, value in expected.items()):
        raise ValueError("RDS dependency ownership tags could not be verified.")


def validate_rds_bundle_tags(
        tag_sets: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
    """Validate every resource tag set before a multi-resource operation starts."""
    if not isinstance(tag_sets, dict) or not tag_sets:
        raise ValueError("RDS bundle tags are required.")
    validated = {}
    owner = None
    for key, tags in tag_sets.items():
        if not isinstance(key, str) or not key:
            raise ValueError("RDS bundle tag-set keys are invalid.")
        _tag_list(tags)
        current_owner = _validate_owner_tags(tags)
        if owner is not None and current_owner != owner:
            raise ValueError("RDS bundle resources must share the same ownership tags.")
        owner = current_owner
        validated[key] = dict(tags)
    return validated


def validate_rds_tag_changes(
        changes: dict[str, str | None]) -> dict[str, str | None]:
    if not isinstance(changes, dict) or any(
            not isinstance(key, str) or not key or len(key) > 128 or
            (value is not None and
             (not isinstance(value, str) or len(value) > 256))
            for key, value in changes.items()):
        raise ValueError("RDS tag changes are invalid.")
    if _OWNER_KEYS.intersection(changes):
        raise ValueError("RDS tool ownership tags cannot be changed.")
    if any("password" in key.lower() or "secret" in key.lower()
           for key in changes):
        raise ValueError("Credentials and secrets must not be stored in RDS tags.")
    return dict(changes)


def validate_rds_tag_batch(
        current_tag_sets: dict[str, dict[str, str]],
        changes: dict[str, str | None]) -> dict[str, dict[str, str]]:
    current = validate_rds_bundle_tags(current_tag_sets)
    changes = validate_rds_tag_changes(changes)
    updated = {}
    for key, tags in current.items():
        result = {tag: value for tag, value in tags.items() if tag not in changes}
        result.update({tag: value for tag, value in changes.items() if value is not None})
        _tag_list(result)
        updated[key] = result
    return updated


def _error_code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _one(response: dict, collection: str, id_field: str, resource_id: str) -> dict:
    values = response.get(collection)
    if not isinstance(values, list):
        raise ValueError("RDS returned incomplete resource evidence.")
    if not values:
        return {}
    if len(values) != 1 or not isinstance(values[0], dict) or \
            values[0].get(id_field) != resource_id:
        raise ValueError("The exact tracked RDS resource could not be verified.")
    return values[0]


def _require_complete_result(response: dict, label: str) -> None:
    if not isinstance(response, dict) or response.get("Marker") not in (None, ""):
        raise ValueError(f"{label} listing is incomplete.")


def _role_trusts_rds(document) -> bool:
    if isinstance(document, str):
        try:
            document = json.loads(unquote(document))
        except (TypeError, json.JSONDecodeError):
            return False
    if not isinstance(document, dict):
        return False
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal", {})
        services = principal.get("Service") if isinstance(principal, dict) else None
        actions = statement.get("Action", [])
        if isinstance(services, str):
            services = [services]
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(services, list) and _RDS_TRUST in services and \
                isinstance(actions, list) and "sts:AssumeRole" in actions:
            return True
    return False


def verify_service_linked_role(session) -> str:
    """Verify, but never create, the existing RDS service-linked role."""
    role = session.client("iam", config=_RETRIES).get_role(RoleName=_ROLE_NAME).get("Role")
    expected_arn = (
        f"arn:aws:iam::{_ACCOUNT}:role{_ROLE_PATH}{_ROLE_NAME}"
    )
    if not isinstance(role, dict) or role.get("RoleName") != _ROLE_NAME or \
            role.get("Path") != _ROLE_PATH or role.get("Arn") != expected_arn or \
            not _role_trusts_rds(role.get("AssumeRolePolicyDocument")):
        raise ValueError("The existing RDS service-linked role could not be verified.")
    return expected_arn


def _vpc_and_subnets(session, vpc_id: str, subnet_ids: list[str]) -> list[dict]:
    if len(subnet_ids) < 2 or len(set(subnet_ids)) != len(subnet_ids):
        raise ValueError("At least two distinct private subnets are required.")
    ec2 = session.client("ec2", config=_RETRIES)
    vpcs = ec2.describe_vpcs(VpcIds=[vpc_id]).get("Vpcs", [])
    if len(vpcs) != 1 or vpcs[0].get("VpcId") != vpc_id or \
            vpcs[0].get("IsDefault") is not False or vpcs[0].get("State") != "available":
        raise ValueError("RDS requires an available, dedicated, non-default VPC.")

    subnets = ec2.describe_subnets(SubnetIds=sorted(subnet_ids)).get("Subnets", [])
    if not isinstance(subnets, list) or len(subnets) != len(subnet_ids):
        raise ValueError("RDS subnet dependencies could not be verified.")
    by_id = {subnet.get("SubnetId"): subnet for subnet in subnets
             if isinstance(subnet, dict)}
    if set(by_id) != set(subnet_ids):
        raise ValueError("RDS subnet dependencies could not be verified.")
    zones = set()
    for subnet_id in subnet_ids:
        subnet = by_id[subnet_id]
        zone = subnet.get("AvailabilityZoneId") or subnet.get("AvailabilityZone")
        if subnet.get("VpcId") != vpc_id or subnet.get("State") != "available" or \
                subnet.get("MapPublicIpOnLaunch") is not False or not zone or zone in zones:
            raise ValueError("RDS requires private, available subnets in distinct Availability Zones.")
        zones.add(zone)

    tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ).get("RouteTables", [])
    if not isinstance(tables, list) or not tables:
        raise ValueError("RDS subnet route tables could not be verified.")
    for subnet_id in subnet_ids:
        associated = [
            table for table in tables
            if any(item.get("SubnetId") == subnet_id
                   for item in table.get("Associations", []))
        ]
        if not associated:
            associated = [
                table for table in tables
                if any(item.get("Main") is True
                       for item in table.get("Associations", []))
            ]
        if len(associated) != 1:
            raise ValueError("RDS subnet route-table association is ambiguous.")
        for route in associated[0].get("Routes", []):
            destination = route.get("DestinationCidrBlock") == "0.0.0.0/0" or \
                route.get("DestinationIpv6CidrBlock") == "::/0"
            if destination and str(route.get("GatewayId", "")).startswith("igw-") and \
                    route.get("State", "active") == "active":
                raise ValueError("RDS subnets must not have a default route to an internet gateway.")
    return [by_id[subnet_id] for subnet_id in sorted(subnet_ids)]


def _instance_record(session, resource_id: str) -> dict | None:
    try:
        response = _client(session).describe_db_instances(
            DBInstanceIdentifier=resource_id)
    except ClientError as exc:
        if _error_code(exc) in _NOT_FOUND["instance"]:
            return None
        raise
    _require_complete_result(response, "RDS instance")
    result = _one(response, "DBInstances", "DBInstanceIdentifier", resource_id)
    return result or None


def _automated_backup_record(session, dbi_resource_id: str) -> dict | None:
    try:
        response = _client(session).describe_db_instance_automated_backups(
            DbiResourceId=dbi_resource_id)
    except ClientError as exc:
        if _error_code(exc) in ("DBInstanceAutomatedBackupNotFound",
                                "DBInstanceAutomatedBackupNotFoundFault"):
            return None
        raise
    _require_complete_result(response, "RDS automated-backup")
    backups = response.get("DBInstanceAutomatedBackups")
    if not isinstance(backups, list):
        raise ValueError("RDS automated-backup evidence is incomplete.")
    if any(not isinstance(backup, dict) for backup in backups):
        raise ValueError("RDS automated-backup evidence is malformed.")
    if any(backup.get("DbiResourceId") != dbi_resource_id for backup in backups):
        raise ValueError("RDS returned an automated backup for a different DB generation.")
    if len(backups) > 1:
        raise ValueError("Multiple RDS automated backups share one DB generation; cleanup is ambiguous.")
    return backups[0] if backups else None


def _snapshot_record(session, resource_id: str) -> dict | None:
    try:
        response = _client(session).describe_db_snapshots(
            DBSnapshotIdentifier=resource_id, IncludeShared=False, IncludePublic=False)
    except ClientError as exc:
        if _error_code(exc) in _NOT_FOUND["snapshot"]:
            return None
        raise
    _require_complete_result(response, "RDS snapshot")
    result = _one(response, "DBSnapshots", "DBSnapshotIdentifier", resource_id)
    return result or None


def _subnet_group_record(session, resource_id: str) -> dict | None:
    try:
        response = _client(session).describe_db_subnet_groups(
            DBSubnetGroupName=resource_id)
    except ClientError as exc:
        if _error_code(exc) in _NOT_FOUND["subnet_group"]:
            return None
        raise
    _require_complete_result(response, "RDS subnet-group")
    result = _one(response, "DBSubnetGroups", "DBSubnetGroupName", resource_id)
    return result or None


def _timestamp(value) -> str | None:
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def _backup_matches_source_time(backup_time: str | None, source_time: str | None) -> bool:
    if not backup_time or not source_time:
        return False
    try:
        backup = datetime.fromisoformat(backup_time)
        source = datetime.fromisoformat(source_time)
    except ValueError:
        return False
    if backup.utcoffset() is None or source.utcoffset() is None:
        return False
    return backup == source or (backup.microsecond == 0 and
                                backup == source.replace(microsecond=0))


def _snapshot_identity(snapshot: dict, source_id: str,
                       source_resource_id: str) -> dict:
    subnet_id = snapshot.get("DBSnapshotIdentifier")
    arn = snapshot.get("DBSnapshotArn")
    created = _timestamp(snapshot.get("SnapshotCreateTime"))
    if not all(isinstance(value, str) and value for value in (subnet_id, arn, created)) or \
            snapshot.get("DbiResourceId") != source_resource_id or \
            snapshot.get("DBInstanceIdentifier") != source_id:
        raise ValueError("RDS snapshot generation evidence is incomplete or mismatched.")
    return {
        "snapshot_id": subnet_id,
        "snapshot_arn": arn,
        "source_instance_id": source_id,
        "source_dbi_resource_id": source_resource_id,
        "snapshot_create_time": created,
    }


def _instance_identity(instance: dict, resource_id: str, expected: dict) -> dict:
    if expected.get("response_mismatch") is True:
        raise ValueError("RDS instance create response mismatched the requested configuration.")
    subnet_group = instance.get("DBSubnetGroup", {})
    actual = {
        "id": instance.get("DBInstanceIdentifier"),
        "requested_id": expected.get("requested_id"),
        "creation_token": expected.get("creation_token"),
        "dbi_resource_id": instance.get("DbiResourceId"),
        "arn": instance.get("DBInstanceArn"),
        "engine": instance.get("Engine"),
        "engine_version": instance.get("EngineVersion"),
        "kms_key_id": instance.get("KmsKeyId"),
        "storage_type": instance.get("StorageType"),
        "iops": instance.get("Iops"),
        "instance_create_time": _timestamp(instance.get("InstanceCreateTime")),
        "vpc_id": subnet_group.get("VpcId"),
        "subnet_group_name": subnet_group.get("DBSubnetGroupName"),
        "subnet_ids": sorted(
            item.get("SubnetIdentifier") for item in subnet_group.get("Subnets", [])
            if isinstance(item, dict) and isinstance(item.get("SubnetIdentifier"), str)
        ),
        "security_group_ids": sorted(
            item.get("VpcSecurityGroupId") for item in instance.get("VpcSecurityGroups", [])
            if isinstance(item, dict) and isinstance(item.get("VpcSecurityGroupId"), str)
        ),
        "publicly_accessible": instance.get("PubliclyAccessible"),
        "storage_encrypted": instance.get("StorageEncrypted"),
        "deletion_protection": instance.get("DeletionProtection"),
        "copy_tags_to_snapshot": instance.get("CopyTagsToSnapshot"),
        "backup_retention_period": instance.get("BackupRetentionPeriod"),
        "response_mismatch": False,
        "create_response": expected.get("create_response", {}),
    }
    for key, value in expected.items():
        if key in actual and value not in (None, [], "") and actual[key] != value:
            raise ValueError("RDS instance creation evidence does not match the observed instance.")
    if actual["id"] != resource_id or not actual["dbi_resource_id"] or \
            not actual["arn"] or actual["publicly_accessible"] is not False or \
            not actual["instance_create_time"] or \
            actual["storage_encrypted"] is not True or \
            not actual["kms_key_id"] or actual["storage_type"] != "gp2" or \
            (actual["iops"] is not None and type(actual["iops"]) is not int) or \
            actual["copy_tags_to_snapshot"] is not True or \
            type(actual["backup_retention_period"]) is not int or \
            not 1 <= actual["backup_retention_period"] <= 35:
        raise ValueError("RDS instance identity or private-state evidence is incomplete.")
    return actual


def _verify_source(session, source_id: str, source_identity: str) -> tuple[dict, dict]:
    expected = _identity(source_identity)
    if expected.get("id") != source_id or not expected.get("dbi_resource_id"):
        raise ValueError("The tracked RDS source identity is incomplete.")
    instance = _instance_record(session, source_id)
    if instance is None or instance.get("DBInstanceStatus") != "available":
        raise ValueError("The exact tracked RDS source instance is not available.")
    actual = _instance_identity(instance, source_id, expected)
    if any(expected.get(key) != actual.get(key) for key in (
            "id", "dbi_resource_id", "arn", "engine", "engine_version", "vpc_id",
            "kms_key_id", "storage_type", "iops",
            "subnet_group_name", "subnet_ids", "security_group_ids",
            "instance_create_time", "publicly_accessible", "storage_encrypted", "deletion_protection",
            "copy_tags_to_snapshot", "backup_retention_period")):
        raise ValueError("The tracked RDS source identity has changed.")
    tags = _read_tags(session, instance.get("DBInstanceArn"))
    if any(not tags.get(key) for key in _OWNER_KEYS) or \
            tags.get("managed-by") != "aws-resource-tool" or \
            tags.get("team") != "omnitrix" or \
            tags.get("run-id") != expected.get("creation_token"):
        raise ValueError("The source RDS instance ownership tags could not be verified.")
    return instance, expected


def _read_tags(session, resource_arn: str) -> dict[str, str]:
    if not isinstance(resource_arn, str) or not resource_arn:
        raise ValueError("RDS resource ARN is missing.")
    response = _client(session).list_tags_for_resource(ResourceName=resource_arn)
    return _tags(response.get("TagList"))


def _update_tags(session, resource_arn: str,
                 changes: dict[str, str | None]) -> None:
    changes = validate_rds_tag_changes(changes)
    client = _client(session)
    additions = [{"Key": key, "Value": value} for key, value in sorted(changes.items())
                 if value is not None]
    removals = sorted(key for key, value in changes.items() if value is None)
    if additions:
        client.add_tags_to_resource(ResourceName=resource_arn, Tags=additions)
    if removals:
        client.remove_tags_from_resource(ResourceName=resource_arn, TagKeys=removals)


def _wait_for(session, resource_id: str, kind: str, timeout_seconds: int) -> dict:
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 900:
        raise ValueError("RDS wait timeout must be from 1 to 900 seconds.")
    deadline = monotonic() + timeout_seconds
    while True:
        if kind == "instance":
            resource = _instance_record(session, resource_id)
            status = resource.get("DBInstanceStatus") if resource else None
            progressing = {
                "creating", "backing-up", "configuring-enhanced-monitoring",
                "storage-optimization",
            }
        elif kind == "subnet_group":
            resource = _subnet_group_record(session, resource_id)
            status = resource.get("SubnetGroupStatus") if resource else None
            progressing = set()
            if status == "Complete":
                return resource
        else:
            resource = _snapshot_record(session, resource_id)
            status = resource.get("Status") if resource else None
            progressing = {"creating", "copying"}
        if status == "available":
            return resource
        if status not in progressing:
            raise ValueError("RDS resource is in an uncertain state; cleanup remains pending.")
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise ValueError("RDS operation timed out; use status recovery before retrying.")
        sleep(min(2, remaining))


class DBSubnetGroupHandler:
    """Create DB subnet groups only from verified private subnets."""

    kind = "rds-db-subnet-group"

    @staticmethod
    def validate_plan_dependencies(kinds: list[str]) -> None:
        if kinds.count("vpc") != 1 or kinds.count("subnet") < 2 or \
                len(kinds) != 1 + kinds.count("subnet"):
            raise ValueError("An RDS subnet group requires one VPC and at least two subnets.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("RDS subnet groups require per-create name-race acceptance.")

    @staticmethod
    def validate_config(config: dict) -> dict:
        if not isinstance(config, dict) or \
                config != {"accept_subnet_group_name_race": True}:
            raise ValueError("RDS subnet groups require explicit name-race acceptance.")
        return dict(config)

    def create_configured(self, session, name: str, tags: dict[str, str],
                          dependencies: dict[str, Dependency],
                          config: dict) -> CreatedResource:
        self.validate_config(config)
        name = _identifier(name, "DB subnet group name")
        items = list(dependencies.values())
        vpcs = [item.resource_id for item in items if item.kind == "vpc"]
        subnets = [item.resource_id for item in items if item.kind == "subnet"]
        self.validate_plan_dependencies([item.kind for item in items])
        if len(vpcs) != 1 or any(not item for item in vpcs + subnets):
            raise ValueError("RDS subnet-group dependency IDs are incomplete.")
        _vpc_and_subnets(session, vpcs[0], subnets)
        verify_service_linked_role(session)
        response = _client(session).create_db_subnet_group(
            DBSubnetGroupName=name,
            DBSubnetGroupDescription="Managed private subnet group",
            SubnetIds=sorted(subnets),
            Tags=_tag_list(tags),
        )
        group = response.get("DBSubnetGroup", {})
        resource_id = group.get("DBSubnetGroupName")
        if not isinstance(resource_id, str) or not resource_id:
            raise ValueError("RDS returned no subnet-group ID; outcome remains uncertain.")
        observed_subnets = sorted(
            item["SubnetIdentifier"] for item in group.get("Subnets", [])
            if isinstance(item, dict) and isinstance(item.get("SubnetIdentifier"), str)
        )
        identity = {
            "id": resource_id,
            "requested_id": name,
            "requested_vpc_id": vpcs[0],
            "requested_subnet_ids": sorted(subnets),
            "response_mismatch": resource_id != name or group.get("VpcId") != vpcs[0] or
                observed_subnets != sorted(subnets),
            "arn": group.get("DBSubnetGroupArn"),
            "vpc_id": group.get("VpcId"),
            "subnet_ids": observed_subnets,
            "status": group.get("SubnetGroupStatus"),
        }
        return CreatedResource(resource_id, _encode(identity))

    def capture_identity(self, session, resource_id: str, identity: str) -> str:
        expected = _identity(identity)
        if expected.get("response_mismatch") is True:
            raise ValueError("RDS subnet-group create response mismatched the requested ID.")
        group = _subnet_group_record(session, resource_id)
        if group is None or group.get("SubnetGroupStatus") != "Complete":
            raise ValueError("The RDS subnet group is not yet ready.")
        actual = {
            "id": group.get("DBSubnetGroupName"),
            "requested_id": expected.get("requested_id"),
            "response_mismatch": False,
            "arn": group.get("DBSubnetGroupArn"),
            "vpc_id": group.get("VpcId"),
            "subnet_ids": sorted(
                item["SubnetIdentifier"] for item in group.get("Subnets", [])
                if isinstance(item, dict) and isinstance(item.get("SubnetIdentifier"), str)
            ),
            "status": group.get("SubnetGroupStatus"),
        }
        for key in ("id", "arn", "vpc_id", "subnet_ids"):
            if expected.get(key) not in (None, [], "") and expected[key] != actual[key]:
                raise ValueError("The RDS subnet-group identity changed.")
        if not actual["arn"] or not actual["vpc_id"] or len(actual["subnet_ids"]) < 2:
            raise ValueError("RDS subnet-group identity evidence is incomplete.")
        return _encode(actual)

    def state(self, session, resource_id: str) -> str:
        group = _subnet_group_record(session, resource_id)
        return "absent" if group is None else str(group.get("SubnetGroupStatus", "unknown"))

    def wait_until_available(self, session, resource_id: str,
                             timeout_seconds: int = 300) -> dict:
        return _wait_for(session, resource_id, "subnet_group", timeout_seconds)

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _identity(identity)
        actual = self.capture_identity(session, resource_id, identity)
        return _identity(actual).get("id") == resource_id and \
            expected.get("id") == resource_id

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        group = _subnet_group_record(session, resource_id)
        if group is None:
            raise ValueError("The tracked RDS subnet group is absent.")
        return _read_tags(session, group.get("DBSubnetGroupArn"))

    def update_tags(self, session, resource_id: str,
                    changes: dict[str, str | None]) -> None:
        verify_service_linked_role(session)
        group = _subnet_group_record(session, resource_id)
        if group is None:
            raise ValueError("The tracked RDS subnet group is absent.")
        _update_tags(session, group.get("DBSubnetGroupArn"), changes)

    def delete(self, session, resource_id: str) -> None:
        verify_service_linked_role(session)
        group = _subnet_group_record(session, resource_id)
        if group is None or group.get("SubnetGroupStatus") != "Complete":
            raise ValueError("RDS subnet-group deletion requires a verified ready group.")
        _client(session).delete_db_subnet_group(DBSubnetGroupName=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        return _subnet_group_record(session, resource_id) is not None


class DBAutomatedBackupHandler:
    """Track RDS-generated automated backups by the source generation's immutable ID."""

    kind = "rds-db-automated-backup"

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("RDS automated backups are generated by their tracked DB instance.")

    @staticmethod
    def record_for_instance(instance_id: str, initial_identity: str,
                            ownership_tags: dict[str, str]) -> CreatedResource:
        source = _identity(initial_identity)
        owner = _validate_owner_tags(ownership_tags)
        dbi_resource_id = source.get("dbi_resource_id")
        retention = source.get("backup_retention_period")
        if source.get("id") != instance_id or not isinstance(dbi_resource_id, str) or \
                not dbi_resource_id:
            raise ValueError(
                "RDS automated-backup ID is not yet available; keep the instance pending "
                "and capture its identity before recording the child."
            )
        if owner["run-id"] != source.get("creation_token") or \
                type(retention) is not int or not 1 <= retention <= 35:
            raise ValueError("RDS automated-backup ownership or retention evidence is incomplete.")
        intent = {
            "dbi_resource_id": dbi_resource_id,
            "source_instance_id": instance_id,
            "source_instance_arn": source.get("arn"),
            "source_instance_create_time": source.get("instance_create_time"),
            "source_identity": initial_identity,
            "backup_retention_period": retention,
            "backup_arn": None,
            "backup_db_instance_arn": None,
            "ownership_tags": owner,
            "verified": False,
        }
        return CreatedResource(dbi_resource_id, _encode(intent))

    @staticmethod
    def _checked_record(session, resource_id: str, identity: str,
                        allowed_statuses: set[str],
                        source_identity: str | None = None) -> tuple[dict, dict]:
        expected = _identity(identity)
        if source_identity is not None:
            source = _identity(source_identity)
            if source.get("id") != expected.get("source_instance_id") or \
                    source.get("dbi_resource_id") != resource_id:
                raise ValueError("RDS automated-backup source identity changed.")
            expected.update({
                "source_instance_arn": source.get("arn"),
                "source_instance_create_time": source.get("instance_create_time"),
                "backup_retention_period": source.get("backup_retention_period"),
                "source_identity": source_identity,
            })
        if expected.get("dbi_resource_id") != resource_id or \
                expected.get("source_dbi_resource_id", resource_id) != resource_id:
            raise ValueError("RDS automated-backup identity does not match its tracked child ID.")
        record = _automated_backup_record(session, resource_id)
        if record is None:
            raise ValueError("The tracked RDS automated backup is absent or not yet visible.")
        status = record.get("Status")
        if status not in allowed_statuses:
            raise ValueError("RDS automated backup is in an uncertain state.")
        source_id = expected.get("source_instance_id")
        source_arn = expected.get("source_instance_arn")
        source_create_time = expected.get("source_instance_create_time")
        source_identity = expected.get("source_identity")
        if not isinstance(source_identity, str):
            raise ValueError("RDS automated-backup source identity is missing.")
        source_expected = _identity(source_identity)
        if source_expected.get("id") != source_id or \
                source_expected.get("dbi_resource_id") != resource_id or \
                not source_expected.get("arn") or \
                not source_expected.get("instance_create_time") or \
                source_expected.get("backup_retention_period") != \
                expected.get("backup_retention_period") or \
                source_expected.get("creation_token") != \
                expected.get("ownership_tags", {}).get("run-id"):
            raise ValueError("Refreshed RDS source ARN, generation, retention, or owner is missing.")
        instance = _instance_record(session, source_id)
        if instance is not None:
            observed_source = _instance_identity(instance, source_id, source_expected)
            if instance.get("DBInstanceStatus") not in {"available", "deleting"}:
                raise ValueError("RDS automated-backup source is in an uncertain state.")
            if observed_source.get("arn") != source_expected.get("arn") or \
                    observed_source.get("instance_create_time") != \
                    source_expected.get("instance_create_time"):
                raise ValueError("RDS automated-backup source generation changed.")
        source_arn = source_expected.get("arn")
        source_create_time = source_expected.get("instance_create_time")
        backup_create_time = _timestamp(record.get("InstanceCreateTime"))
        if record.get("DbiResourceId") != resource_id or \
                record.get("DBInstanceIdentifier") != source_id or \
                not _backup_matches_source_time(backup_create_time, source_create_time) or \
                type(record.get("BackupRetentionPeriod")) is not int or \
                record["BackupRetentionPeriod"] != expected.get("backup_retention_period"):
            raise ValueError("RDS automated-backup generation or retention does not match its source.")
        backup_arn = record.get("DBInstanceAutomatedBackupsArn")
        backup_db_instance_arn = record.get("DBInstanceArn")
        if expected.get("backup_arn") not in (None, backup_arn) or \
                expected.get("backup_db_instance_arn") not in (None, backup_db_instance_arn):
            raise ValueError("RDS automated-backup ARN changed.")
        owner = _validate_owner_tags(expected.get("ownership_tags"))
        tag_list = record.get("TagList")
        if tag_list is not None:
            observed_tags = _tags(tag_list)
            if any(key in observed_tags and observed_tags[key] != value
                   for key, value in owner.items()):
                raise ValueError("RDS automated-backup ownership tags conflict with its parent.")
        actual = {
            "dbi_resource_id": resource_id,
            "source_dbi_resource_id": resource_id,
            "source_instance_id": source_id,
            "source_instance_arn": source_arn,
            "source_instance_create_time": source_create_time,
            "source_identity": source_identity,
            "backup_retention_period": record["BackupRetentionPeriod"],
            "backup_arn": backup_arn,
            "backup_db_instance_arn": backup_db_instance_arn,
            "ownership_tags": owner,
            "verified": True,
        }
        return record, actual

    def capture_identity(self, session, resource_id: str, initial_identity: str,
                         source_identity: str | None = None) -> str:
        _, actual = self._checked_record(
            session, resource_id, initial_identity, {"active", "retained"},
            source_identity=source_identity)
        return _encode(actual)

    def state(self, session, resource_id: str) -> str:
        record = _automated_backup_record(session, resource_id)
        return "absent" if record is None else str(record.get("Status", "unknown"))

    def wait_until_available(self, session, resource_id: str,
                             timeout_seconds: int = 300) -> dict:
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 900:
            raise ValueError("RDS wait timeout must be from 1 to 900 seconds.")
        deadline = monotonic() + timeout_seconds
        while True:
            record = _automated_backup_record(session, resource_id)
            status = record.get("Status") if record else None
            if status == "active":
                return record
            if status not in (None, "creating"):
                raise ValueError("RDS automated backup is in an uncertain state.")
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise ValueError("RDS automated backup remains unverified; use status recovery.")
            sleep(min(2, remaining))

    def wait_until_absent(self, session, resource_id: str,
                          timeout_seconds: int = 300) -> bool:
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 900:
            raise ValueError("RDS wait timeout must be from 1 to 900 seconds.")
        deadline = monotonic() + timeout_seconds
        while True:
            record = _automated_backup_record(session, resource_id)
            if record is None:
                return True
            if record.get("Status") not in {"active", "retained", "deleting"}:
                raise ValueError("RDS automated backup is in an uncertain deletion state.")
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise ValueError("RDS automated-backup deletion remains pending.")
            sleep(min(2, remaining))

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        actual = _identity(self.capture_identity(session, resource_id, identity))
        expected = _identity(identity)
        return expected.get("verified") is True and all(
            expected.get(key) == actual.get(key) for key in (
                "dbi_resource_id", "source_dbi_resource_id", "source_instance_id",
                "source_instance_arn", "source_instance_create_time",
                "backup_retention_period", "backup_arn", "backup_db_instance_arn", "ownership_tags",
            )
        )

    def matches_deletion_identity(self, session, resource_id: str, identity: str) -> bool:
        record, actual = self._checked_record(
            session, resource_id, identity, {"active", "retained", "deleting"})
        expected = _identity(identity)
        if expected.get("verified") is not True:
            raise ValueError("RDS automated-backup identity was not checkpointed as verified.")
        return record.get("DbiResourceId") == resource_id and all(
            expected.get(key) == actual.get(key) for key in (
                "dbi_resource_id", "source_dbi_resource_id", "source_instance_id",
                "source_instance_arn", "source_instance_create_time",
                "backup_retention_period", "backup_arn", "backup_db_instance_arn", "ownership_tags",
            )
        )

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        record = _automated_backup_record(session, resource_id)
        if record is None:
            raise ValueError("The tracked RDS automated backup is absent.")
        tag_list = record.get("TagList")
        if tag_list is None:
            return {}
        return _tags(tag_list)

    def update_tags(self, session, resource_id: str,
                    changes: dict[str, str | None]) -> None:
        raise ValueError("RDS automated-backup tags are not independently mutable.")

    def delete(self, session, resource_id: str) -> None:
        if _automated_backup_record(session, resource_id) is None:
            return
        raise ValueError(
            "RDS automated-backup cleanup is coupled to parent deletion; "
            "verify absence after DeleteAutomatedBackups=True."
        )

    def exists(self, session, resource_id: str) -> bool:
        return _automated_backup_record(session, resource_id) is not None


class DBInstanceHandler:
    """Create private RDS instances with ephemeral passwords and bounded waits."""

    kind = "rds-db-instance"

    @staticmethod
    def validate_plan_dependencies(kinds: list[str]) -> None:
        if sorted(kinds) != sorted(["rds-db-subnet-group", "security-group"]):
            raise ValueError("An RDS instance requires one DB subnet group and one security group.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("RDS instances require explicit engine, version, cost approval, and password.")

    @staticmethod
    def validate_config(config: dict) -> dict:
        return _validate_instance_config(config)

    @staticmethod
    def preflight(session, config: dict, password: str) -> dict[str, str]:
        config = _validate_instance_config(config)
        _validate_postgres_password(password)
        key_arn = _existing_rds_kms_key_arn(session)
        _validate_orderable_instance(session, config)
        return {"KmsKeyId": key_arn, "StorageType": "gp2"}

    def create_configured(self, session, name: str, tags: dict[str, str],
                          dependencies: dict[str, Dependency], config: dict,
                          creation_token: str, password: str,
                          prerequisites: dict[str, str]) -> CreatedResource:
        name = _identifier(name, "DB instance identifier")
        config = self.validate_config(config)
        kms_key_arn = _validate_kms_prerequisites(session, prerequisites)
        _validate_owner_tags(tags)
        _text(creation_token, "RDS creation token")
        if tags["run-id"] != creation_token:
            raise ValueError("RDS creation token must match the instance ownership run ID.")
        _validate_postgres_password(password)

        items = list(dependencies.values())
        self.validate_plan_dependencies([item.kind for item in items])
        groups = [item.resource_id for item in items if item.kind == "rds-db-subnet-group"]
        groups_sg = [item.resource_id for item in items if item.kind == "security-group"]
        if len(groups) != 1 or len(groups_sg) != 1 or not groups[0] or not groups_sg[0]:
            raise ValueError("RDS instance dependency IDs are incomplete.")
        group = _subnet_group_record(session, groups[0])
        if group is None or group.get("SubnetGroupStatus") != "Complete" or \
                group.get("DBSubnetGroupName") == "default":
            raise ValueError("The tracked RDS DB subnet group is not ready.")
        _verify_owner_tags(
            _read_tags(session, group.get("DBSubnetGroupArn")), tags)
        subnet_ids = sorted(
            subnet.get("SubnetIdentifier") for subnet in group.get("Subnets", [])
            if isinstance(subnet, dict) and isinstance(subnet.get("SubnetIdentifier"), str)
        )
        vpc_id = group.get("VpcId")
        _vpc_and_subnets(session, vpc_id, subnet_ids)
        security_groups = session.client("ec2", config=_RETRIES).describe_security_groups(
            GroupIds=groups_sg).get("SecurityGroups", [])
        if len(security_groups) != 1 or security_groups[0].get("GroupId") != groups_sg[0] or \
                security_groups[0].get("VpcId") != vpc_id or \
                security_groups[0].get("GroupName") == "default" or any(
                    cidr.get("CidrIp") == "0.0.0.0/0" or cidr.get("CidrIpv6") == "::/0"
                    for rule in security_groups[0].get("IpPermissions", [])
                    for cidr in rule.get("IpRanges", []) + rule.get("Ipv6Ranges", [])
                ):
            raise ValueError("The RDS security group is absent, public, or in a different VPC.")
        _verify_owner_tags(_tags(security_groups[0].get("Tags", [])), tags)
        verify_service_linked_role(session)
        request = {
            "DBInstanceIdentifier": name,
            "DBInstanceClass": config["DBInstanceClass"],
            "AllocatedStorage": config["AllocatedStorage"],
            "Engine": config["Engine"],
            "EngineVersion": config["EngineVersion"],
            "MasterUsername": config["MasterUsername"],
            "MasterUserPassword": password,
            "ManageMasterUserPassword": False,
            "DBSubnetGroupName": groups[0],
            "VpcSecurityGroupIds": groups_sg,
            "PubliclyAccessible": False,
            "StorageEncrypted": True,
            "KmsKeyId": kms_key_arn,
            "StorageType": "gp2",
            "DeletionProtection": config["DeletionProtection"],
            "BackupRetentionPeriod": config["BackupRetentionPeriod"],
            "MultiAZ": config["MultiAZ"],
            "AutoMinorVersionUpgrade": False,
            "CopyTagsToSnapshot": True,
            "Tags": _tag_list(tags),
        }
        # The API is name-addressed and has no idempotency token; SDK retries are disabled.
        try:
            response = _client(session).create_db_instance(**request)
        except (ClientError, BotoCoreError):
            raise ValueError(
                "RDS create outcome is uncertain; the ephemeral password was not retained."
            ) from None
        instance = response.get("DBInstance", {})
        resource_id = instance.get("DBInstanceIdentifier")
        if not isinstance(resource_id, str) or not resource_id:
            raise ValueError("RDS returned no instance ID; outcome remains uncertain.")
        identity = {
            "id": resource_id,
            "requested_id": name,
            "creation_token": creation_token,
            "dbi_resource_id": instance.get("DbiResourceId"),
            "arn": instance.get("DBInstanceArn"),
            "engine": instance.get("Engine", config["Engine"]),
            "engine_version": instance.get("EngineVersion", config["EngineVersion"]),
            "kms_key_id": kms_key_arn,
            "storage_type": "gp2",
            "iops": instance.get("Iops"),
            "instance_create_time": _timestamp(instance.get("InstanceCreateTime")),
            "vpc_id": vpc_id,
            "subnet_group_name": groups[0],
            "subnet_ids": subnet_ids,
            "security_group_ids": sorted(groups_sg),
            "publicly_accessible": instance.get("PubliclyAccessible"),
            "storage_encrypted": instance.get("StorageEncrypted"),
            "deletion_protection": instance.get("DeletionProtection"),
            "copy_tags_to_snapshot": instance.get("CopyTagsToSnapshot"),
            "backup_retention_period": instance.get(
                "BackupRetentionPeriod", config["BackupRetentionPeriod"]),
            "requested_backup_retention_period": config["BackupRetentionPeriod"],
            "response_mismatch": resource_id != name or
                instance.get("Engine", config["Engine"]) != config["Engine"] or
                instance.get("EngineVersion", config["EngineVersion"]) != config["EngineVersion"] or
                instance.get("KmsKeyId", kms_key_arn) != kms_key_arn or
                instance.get("StorageType", "gp2") != "gp2" or
                instance.get("BackupRetentionPeriod", config["BackupRetentionPeriod"]) !=
                config["BackupRetentionPeriod"],
            "create_response": {
                key: instance.get(key) for key in (
                    "DBInstanceIdentifier", "DBInstanceArn", "DbiResourceId",
                    "DBInstanceStatus", "Engine", "EngineVersion", "InstanceCreateTime",
                    "KmsKeyId", "StorageType", "Iops",
                    "PubliclyAccessible", "StorageEncrypted",
                    "DeletionProtection", "CopyTagsToSnapshot",
                    "BackupRetentionPeriod",
                )
            },
        }
        return CreatedResource(resource_id, _encode(identity))

    def state(self, session, resource_id: str) -> str:
        instance = _instance_record(session, resource_id)
        return "absent" if instance is None else str(
            instance.get("DBInstanceStatus", "unknown"))

    def wait_until_available(self, session, resource_id: str,
                             timeout_seconds: int = 300) -> dict:
        return _wait_for(session, resource_id, "instance", timeout_seconds)

    def capture_identity(self, session, resource_id: str, identity: str) -> str:
        expected = _identity(identity)
        instance = _instance_record(session, resource_id)
        if instance is None or instance.get("DBInstanceStatus") != "available":
            raise ValueError("The RDS instance is not available for identity capture.")
        return _encode(_instance_identity(instance, resource_id, expected))

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _identity(identity)
        instance = _instance_record(session, resource_id)
        if instance is None:
            return False
        if instance.get("DBInstanceStatus") != "available":
            raise ValueError("RDS instance is in an uncertain state.")
        actual = _instance_identity(instance, resource_id, expected)
        keys = ("id", "dbi_resource_id", "arn", "instance_create_time",
                "engine", "engine_version", "kms_key_id", "storage_type",
                "iops", "vpc_id",
                "subnet_group_name", "subnet_ids", "security_group_ids",
                "publicly_accessible", "storage_encrypted", "deletion_protection",
                "copy_tags_to_snapshot", "backup_retention_period")
        return all(expected.get(key) == actual.get(key) for key in keys)

    def matches_deletion_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _identity(identity)
        instance = _instance_record(session, resource_id)
        if instance is None:
            return False
        if instance.get("DBInstanceStatus") not in {"available", "deleting"}:
            raise ValueError("RDS instance is in an uncertain state.")
        actual = _instance_identity(instance, resource_id, expected)
        keys = ("id", "dbi_resource_id", "arn", "instance_create_time",
                "engine", "engine_version", "kms_key_id", "storage_type",
                "iops", "vpc_id",
                "subnet_group_name", "subnet_ids", "security_group_ids",
                "publicly_accessible", "storage_encrypted", "deletion_protection",
                "copy_tags_to_snapshot", "backup_retention_period")
        return all(expected.get(key) == actual.get(key) for key in keys)

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        instance = _instance_record(session, resource_id)
        if instance is None:
            raise ValueError("The tracked RDS instance is absent.")
        return _read_tags(session, instance.get("DBInstanceArn"))

    def update_tags(self, session, resource_id: str,
                    changes: dict[str, str | None]) -> None:
        verify_service_linked_role(session)
        instance = _instance_record(session, resource_id)
        if instance is None:
            raise ValueError("The tracked RDS instance is absent.")
        _update_tags(session, instance.get("DBInstanceArn"), changes)

    def delete(self, session, resource_id: str) -> None:
        raise ValueError("RDS instance deletion requires tracked final-snapshot orchestration.")

    def delete_with_final_snapshot(self, session, resource_id: str, identity: str,
                                   final_snapshot_identifier: str,
                                   automated_backup_identity: str) -> dict[str, str]:
        final_snapshot_identifier = _identifier(
            final_snapshot_identifier, "Final DB snapshot identifier", 255)
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("RDS instance identity changed before deletion.")
        instance = _instance_record(session, resource_id)
        expected = _identity(identity)
        backup = _identity(automated_backup_identity)
        backup_owner = backup.get("ownership_tags")
        if instance is None or instance.get("DeletionProtection") is not False or \
                instance.get("CopyTagsToSnapshot") is not True:
            raise ValueError("Deletion protection or final-snapshot tag propagation blocks deletion.")
        if not isinstance(backup_owner, dict) or \
                backup.get("verified") is not True or \
                backup.get("source_instance_id") != resource_id or \
                backup.get("source_dbi_resource_id") != expected.get("dbi_resource_id") or \
                backup_owner.get("run-id") != expected.get("creation_token") or \
                not DBAutomatedBackupHandler().matches_identity(
                    session, expected.get("dbi_resource_id"), automated_backup_identity):
            raise ValueError("The tracked automated-backup child is not verified for this instance.")
        verify_service_linked_role(session)
        if _snapshot_record(session, final_snapshot_identifier) is not None:
            raise ValueError("Final snapshot identifier already exists; refusing to adopt it.")
        response = _client(session).delete_db_instance(
            DBInstanceIdentifier=resource_id,
            SkipFinalSnapshot=False,
            FinalDBSnapshotIdentifier=final_snapshot_identifier,
            DeleteAutomatedBackups=True,
        )
        deleted = response.get("DBInstance", {})
        if deleted.get("DBInstanceIdentifier") != resource_id or \
                deleted.get("DBInstanceStatus") != "deleting" or \
                deleted.get("DbiResourceId") not in (None, instance.get("DbiResourceId")):
            raise ValueError("RDS delete acknowledgement is uncertain; cleanup remains pending.")
        return {
            "DBInstanceIdentifier": resource_id,
            "DBInstanceArn": instance.get("DBInstanceArn", ""),
            "DbiResourceId": instance.get("DbiResourceId", ""),
            "DBInstanceStatus": "deleting",
            "FinalDBSnapshotIdentifier": final_snapshot_identifier,
            "AutomatedBackupDbiResourceId": expected["dbi_resource_id"],
            "DeleteAutomatedBackups": "true",
        }

    def exists(self, session, resource_id: str) -> bool:
        return _instance_record(session, resource_id) is not None


class DBSnapshotHandler:
    """Create and remove snapshots only through tracked instance evidence."""

    kind = "rds-db-snapshot"

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("RDS snapshots require a manifest-tracked source instance.")

    def create_from_tracked_instance(self, session, name: str, tags: dict[str, str],
                                     source_resource_id: str,
                                     source_identity: str) -> CreatedResource:
        name = _identifier(name, "DB snapshot identifier", 255)
        if not isinstance(source_identity, str) or not source_identity:
            raise ValueError("A tracked source RDS identity is required.")
        _, expected = _verify_source(session, source_resource_id, source_identity)
        verify_service_linked_role(session)
        response = _client(session).create_db_snapshot(
            DBSnapshotIdentifier=name,
            DBInstanceIdentifier=source_resource_id,
            Tags=_tag_list(tags),
        )
        snapshot = response.get("DBSnapshot", {})
        resource_id = snapshot.get("DBSnapshotIdentifier")
        if not isinstance(resource_id, str) or not resource_id:
            raise ValueError("RDS returned no snapshot ID; outcome remains uncertain.")
        # Return the AWS response evidence immediately; the caller must checkpoint before describing.
        evidence = {
            "snapshot_id": resource_id,
            "snapshot_arn": snapshot.get("DBSnapshotArn"),
            "source_instance_id": source_resource_id,
            "source_dbi_resource_id": expected["dbi_resource_id"],
            "snapshot_create_time": _timestamp(snapshot.get("SnapshotCreateTime")),
            "response_status": snapshot.get("Status"),
            "response_dbi_resource_id": snapshot.get("DbiResourceId"),
            "response_instance_create_time": _timestamp(snapshot.get("InstanceCreateTime")),
            "create_response": {
                key: snapshot.get(key) for key in (
                    "DBSnapshotIdentifier", "DBSnapshotArn", "DBInstanceIdentifier",
                    "DbiResourceId", "SnapshotCreateTime", "InstanceCreateTime",
                    "Status",
                )
            },
            "response_mismatch": resource_id != name or
                snapshot.get("DBInstanceIdentifier", source_resource_id) != source_resource_id or
                snapshot.get("DbiResourceId", expected["dbi_resource_id"]) !=
                expected["dbi_resource_id"],
        }
        return CreatedResource(resource_id, _encode(evidence))

    def state(self, session, resource_id: str) -> str:
        snapshot = _snapshot_record(session, resource_id)
        return "absent" if snapshot is None else str(snapshot.get("Status", "unknown"))

    def wait_until_available(self, session, resource_id: str,
                             timeout_seconds: int = 300) -> dict:
        return _wait_for(session, resource_id, "snapshot", timeout_seconds)

    def capture_identity(self, session, resource_id: str, initial_identity: str) -> str:
        expected = _identity(initial_identity)
        if expected.get("response_mismatch") is True:
            raise ValueError("RDS snapshot create response mismatched the requested source.")
        snapshot = _snapshot_record(session, resource_id)
        if snapshot is None or snapshot.get("Status") != "available":
            raise ValueError("The RDS snapshot is not available for identity capture.")
        actual = _snapshot_identity(
            snapshot, expected.get("source_instance_id", ""),
            expected.get("source_dbi_resource_id", ""),
        )
        for key, value in expected.items():
            if key in actual and value not in (None, "") and actual[key] != value:
                raise ValueError("RDS snapshot creation evidence does not match the observed snapshot.")
        actual["create_response"] = expected.get("create_response", {})
        return _encode(actual)

    def capture_final_snapshot(self, session, snapshot_id: str,
                               source_resource_id: str, source_identity: str,
                               deletion_receipt: dict[str, str],
                               expected_ownership_tags: dict[str, str]) -> CreatedResource:
        expected = _identity(source_identity)
        if expected.get("id") != source_resource_id or \
                not expected.get("dbi_resource_id") or \
                expected.get("copy_tags_to_snapshot") is not True or \
                not isinstance(deletion_receipt, dict) or \
                deletion_receipt.get("DBInstanceIdentifier") != source_resource_id or \
                deletion_receipt.get("DBInstanceArn") != expected.get("arn") or \
                deletion_receipt.get("DbiResourceId") != expected.get("dbi_resource_id") or \
                deletion_receipt.get("DBInstanceStatus") != "deleting" or \
                deletion_receipt.get("FinalDBSnapshotIdentifier") != snapshot_id or \
                not isinstance(expected_ownership_tags, dict) or \
                not _OWNER_KEYS.issubset(expected_ownership_tags):
            raise ValueError("Final snapshot source identity or ownership evidence is incomplete.")
        snapshot = _snapshot_record(session, snapshot_id)
        if snapshot is None or snapshot.get("Status") != "available":
            raise ValueError("Final snapshot is not yet available; cleanup remains pending.")
        identity = _snapshot_identity(
            snapshot, source_resource_id, expected["dbi_resource_id"])
        tags = _read_tags(session, snapshot.get("DBSnapshotArn"))
        if any(tags.get(key) != value for key, value in expected_ownership_tags.items()):
            raise ValueError("Final snapshot ownership tags were not inherited and verified.")
        return CreatedResource(snapshot_id, _encode(identity))

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _identity(identity)
        if expected.get("snapshot_id") != resource_id or \
                not expected.get("source_dbi_resource_id"):
            raise ValueError("RDS snapshot identity evidence is incomplete.")
        snapshot = _snapshot_record(session, resource_id)
        if snapshot is None:
            return False
        if snapshot.get("Status") != "available":
            raise ValueError("RDS snapshot is in an uncertain state.")
        actual = _snapshot_identity(
            snapshot, expected.get("source_instance_id", ""),
            expected.get("source_dbi_resource_id", ""),
        )
        return all(expected.get(key) == actual.get(key) for key in (
            "snapshot_id", "snapshot_arn", "source_instance_id",
            "source_dbi_resource_id", "snapshot_create_time",
        ))

    def matches_deletion_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _identity(identity)
        if expected.get("snapshot_id") != resource_id or \
                not expected.get("source_dbi_resource_id"):
            raise ValueError("RDS snapshot identity evidence is incomplete.")
        snapshot = _snapshot_record(session, resource_id)
        if snapshot is None:
            return False
        if snapshot.get("Status") not in {"available", "deleting"}:
            raise ValueError("RDS snapshot is in an uncertain state.")
        actual = _snapshot_identity(
            snapshot, expected.get("source_instance_id", ""),
            expected.get("source_dbi_resource_id", ""),
        )
        return all(expected.get(key) == actual.get(key) for key in (
            "snapshot_id", "snapshot_arn", "source_instance_id",
            "source_dbi_resource_id", "snapshot_create_time",
        ))

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        snapshot = _snapshot_record(session, resource_id)
        if snapshot is None:
            raise ValueError("The tracked RDS snapshot is absent.")
        return _read_tags(session, snapshot.get("DBSnapshotArn"))

    def update_tags(self, session, resource_id: str,
                    changes: dict[str, str | None]) -> None:
        verify_service_linked_role(session)
        snapshot = _snapshot_record(session, resource_id)
        if snapshot is None:
            raise ValueError("The tracked RDS snapshot is absent.")
        _update_tags(session, snapshot.get("DBSnapshotArn"), changes)

    def delete(self, session, resource_id: str) -> None:
        verify_service_linked_role(session)
        snapshot = _snapshot_record(session, resource_id)
        if snapshot is None or snapshot.get("Status") != "available":
            raise ValueError("RDS snapshot deletion requires a verified available snapshot.")
        _client(session).delete_db_snapshot(DBSnapshotIdentifier=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        return _snapshot_record(session, resource_id) is not None
