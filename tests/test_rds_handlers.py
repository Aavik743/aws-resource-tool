"""Offline tests for RDS handler safety and lifecycle primitives."""

import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from botocore.exceptions import ClientError
from botocore.session import get_session
from botocore.validate import validate_parameters

from aws_cli.handlers.rds import (
    DBInstanceHandler,
    DBSnapshotHandler,
    DBAutomatedBackupHandler,
    DBSubnetGroupHandler,
    validate_rds_bundle_tags,
    validate_rds_tag_batch,
    verify_service_linked_role,
)
from aws_cli.models import Dependency

OWNER = {"team": "omnitrix", "managed-by": "aws-resource-tool",
         "created-by": "test", "run-id": "run-1"}
KMS_KEY_ID = "00000000-0000-0000-0000-000000000001"
KMS_KEY_ARN = f"arn:aws:kms:us-east-1:325880643273:key/{KMS_KEY_ID}"
DB_IDENTITY = {
    "id": "db-one",
    "creation_token": "run-1",
    "dbi_resource_id": "dbi-123",
    "arn": "arn:aws:rds:us-east-1:325880643273:db:db-one",
    "engine": "postgres",
    "engine_version": "16.1",
    "kms_key_id": KMS_KEY_ARN,
    "storage_type": "gp2",
    "iops": None,
    "instance_create_time": "2026-12-01T00:00:00+00:00",
    "vpc_id": "vpc-1",
    "subnet_group_name": "db-subnet",
    "subnet_ids": ["subnet-a", "subnet-b"],
    "security_group_ids": ["sg-1"],
    "publicly_accessible": False,
    "storage_encrypted": True,
    "deletion_protection": False,
    "copy_tags_to_snapshot": True,
    "backup_retention_period": 7,
}


def _client_error(code: str, operation: str):
    return ClientError({"Error": {"Code": code}}, operation)


class FakeIAM:
    def __init__(self, valid=True):
        self.valid = valid
        self.calls = []

    def get_role(self, **params):
        self.calls.append(params)
        document = {"Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "rds.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]}
        role = {
            "RoleName": "AWSServiceRoleForRDS",
            "Path": "/aws-service-role/rds.amazonaws.com/",
            "Arn": "arn:aws:iam::325880643273:role/aws-service-role/rds.amazonaws.com/AWSServiceRoleForRDS",
            "AssumeRolePolicyDocument": document,
        }
        if not self.valid:
            role["Path"] = "/"
        return {"Role": role}


class FakeEC2:
    def describe_vpcs(self, **_params):
        return {"Vpcs": [{"VpcId": "vpc-1", "IsDefault": False, "State": "available"}]}

    def describe_subnets(self, **params):
        return {"Subnets": [
            {"SubnetId": subnet_id, "VpcId": "vpc-1", "State": "available",
             "MapPublicIpOnLaunch": False,
             "AvailabilityZone": "us-east-1a" if subnet_id == "subnet-a" else "us-east-1b"}
            for subnet_id in params["SubnetIds"]
        ]}

    def describe_route_tables(self, **_params):
        return {"RouteTables": [
            {"Associations": [{"SubnetId": "subnet-a"}],
             "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}]},
            {"Associations": [{"SubnetId": "subnet-b"}],
             "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}]},
        ]}

    def describe_security_groups(self, **_params):
        return {"SecurityGroups": [{
            "GroupId": "sg-1", "VpcId": "vpc-1", "GroupName": "db-sg",
            "IpPermissions": [],
            "Tags": [{"Key": key, "Value": value} for key, value in OWNER.items()],
        }]}


class FakeKMS:
    def __init__(self):
        self.calls = []
        self.alias_pages = {
            None: {
                "Aliases": [{"AliasName": "alias/aws/rds", "TargetKeyId": KMS_KEY_ID}],
                "Truncated": False,
            },
        }
        self.key_metadata = {
            "KeyId": KMS_KEY_ID,
            "Arn": KMS_KEY_ARN,
            "AWSAccountId": "325880643273",
            "Enabled": True,
            "KeyState": "Enabled",
            "KeyManager": "AWS",
            "KeySpec": "SYMMETRIC_DEFAULT",
            "KeyUsage": "ENCRYPT_DECRYPT",
            "Origin": "AWS_KMS",
        }

    def list_aliases(self, **params):
        self.calls.append(("list_aliases", params))
        return self.alias_pages.get(params.get("Marker"), {
            "Aliases": [], "Truncated": False,
        })

    def describe_key(self, **params):
        self.calls.append(("describe_key", params))
        return {"KeyMetadata": dict(self.key_metadata)}


class FakeRDS:
    def __init__(self):
        self.instances = {}
        self.snapshots = {}
        self.automated_backups = {}
        self.subnet_groups = {}
        self.tags = {}
        self.calls = []
        self.response_markers = {}
        self.orderable_pages = {
            None: {
                "OrderableDBInstanceOptions": [{
                    "Engine": "postgres",
                    "EngineVersion": "16.1",
                    "DBInstanceClass": "db.t4g.micro",
                    "StorageType": "gp2",
                    "MinStorageSize": 20,
                    "MaxStorageSize": 65536,
                    "Vpc": True,
                    "SupportsStorageEncryption": True,
                    "MultiAZCapable": True,
                }],
            },
        }
        self.create_instance_response = {
            "DBInstanceIdentifier": "db-new",
            "DBInstanceStatus": "creating",
        }
        self.create_snapshot_response = {
            "DBSnapshotIdentifier": "snapshot-new",
            "DBInstanceIdentifier": "db-one",
            "Status": "creating",
        }

    def create_db_instance(self, **params):
        self.calls.append(("create_db_instance", params))
        return {"DBInstance": dict(self.create_instance_response)}

    def create_db_subnet_group(self, **params):
        self.calls.append(("create_db_subnet_group", params))
        group = {
            "DBSubnetGroupName": params["DBSubnetGroupName"],
            "DBSubnetGroupArn": "arn:aws:rds:us-east-1:325880643273:subgrp:db-subnet",
            "VpcId": "vpc-1",
            "SubnetGroupStatus": "Complete",
            "Subnets": [{"SubnetIdentifier": item} for item in params["SubnetIds"]],
        }
        return {"DBSubnetGroup": group}

    def describe_db_subnet_groups(self, **params):
        self.calls.append(("describe_db_subnet_groups", params))
        group = self.subnet_groups.get(params["DBSubnetGroupName"])
        if group is None:
            if "describe_db_subnet_groups" in self.response_markers:
                return self._with_marker("describe_db_subnet_groups", {"DBSubnetGroups": []})
            raise _client_error("DBSubnetGroupNotFoundFault", "DescribeDBSubnetGroups")
        return self._with_marker("describe_db_subnet_groups", {"DBSubnetGroups": [group]})

    def create_db_snapshot(self, **params):
        self.calls.append(("create_db_snapshot", params))
        return {"DBSnapshot": dict(self.create_snapshot_response)}

    def describe_db_instances(self, **params):
        self.calls.append(("describe_db_instances", params))
        instance = self.instances.get(params["DBInstanceIdentifier"])
        if instance is None:
            if "describe_db_instances" in self.response_markers:
                return self._with_marker("describe_db_instances", {"DBInstances": []})
            raise _client_error("DBInstanceNotFound", "DescribeDBInstances")
        return self._with_marker("describe_db_instances", {"DBInstances": [instance]})

    def describe_orderable_db_instance_options(self, **params):
        self.calls.append(("describe_orderable_db_instance_options", params))
        return self.orderable_pages.get(params.get("Marker"), {
            "OrderableDBInstanceOptions": [],
        })

    def describe_db_instance_automated_backups(self, **params):
        self.calls.append(("describe_db_instance_automated_backups", params))
        record = self.automated_backups.get(params["DbiResourceId"])
        return self._with_marker("describe_db_instance_automated_backups", {
            "DBInstanceAutomatedBackups": [record] if record else []})

    def describe_db_snapshots(self, **params):
        self.calls.append(("describe_db_snapshots", params))
        snapshot = self.snapshots.get(params["DBSnapshotIdentifier"])
        if snapshot is None:
            if "describe_db_snapshots" in self.response_markers:
                return self._with_marker("describe_db_snapshots", {"DBSnapshots": []})
            raise _client_error("DBSnapshotNotFound", "DescribeDBSnapshots")
        return self._with_marker("describe_db_snapshots", {"DBSnapshots": [snapshot]})

    def list_tags_for_resource(self, **params):
        self.calls.append(("list_tags_for_resource", params))
        return {"TagList": [
            {"Key": key, "Value": value}
            for key, value in self.tags.get(params["ResourceName"], {}).items()
        ]}

    def add_tags_to_resource(self, **params):
        self.calls.append(("add_tags_to_resource", params))
        tags = self.tags.setdefault(params["ResourceName"], {})
        tags.update({item["Key"]: item["Value"] for item in params["Tags"]})

    def remove_tags_from_resource(self, **params):
        self.calls.append(("remove_tags_from_resource", params))
        tags = self.tags.setdefault(params["ResourceName"], {})
        for key in params["TagKeys"]:
            tags.pop(key, None)

    def delete_db_instance(self, **params):
        self.calls.append(("delete_db_instance", params))
        if params.get("DeleteAutomatedBackups") is True:
            self.automated_backups.pop("dbi-123", None)
        return {"DBInstance": {
            "DBInstanceIdentifier": params["DBInstanceIdentifier"],
            "DBInstanceStatus": "deleting",
            "DbiResourceId": "dbi-123",
        }}

    def delete_db_snapshot(self, **params):
        self.calls.append(("delete_db_snapshot", params))

    def delete_db_subnet_group(self, **params):
        self.calls.append(("delete_db_subnet_group", params))

    def _with_marker(self, operation, response):
        if operation in self.response_markers:
            response["Marker"] = self.response_markers[operation]
        return response


class FakeSession:
    region_name = "us-east-1"

    def __init__(self, role_valid=True):
        self.iam = FakeIAM(role_valid)
        self.kms = FakeKMS()
        self.rds = FakeRDS()
        self.ec2 = FakeEC2()

    def client(self, service, **_kwargs):
        return {"iam": self.iam, "kms": self.kms,
                "rds": self.rds, "ec2": self.ec2}[service]


def _instance_record(**changes):
    value = {
        "DBInstanceIdentifier": "db-one",
        "DBInstanceArn": DB_IDENTITY["arn"],
        "DbiResourceId": DB_IDENTITY["dbi_resource_id"],
        "DBInstanceStatus": "available",
        "Engine": "postgres",
        "EngineVersion": "16.1",
        "KmsKeyId": KMS_KEY_ARN,
        "StorageType": "gp2",
        "DBSubnetGroup": {
            "VpcId": "vpc-1",
            "DBSubnetGroupName": "db-subnet",
            "Subnets": [{"SubnetIdentifier": "subnet-a"},
                        {"SubnetIdentifier": "subnet-b"}],
        },
        "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-1"}],
        "PubliclyAccessible": False,
        "StorageEncrypted": True,
        "DeletionProtection": False,
        "CopyTagsToSnapshot": True,
        "BackupRetentionPeriod": 7,
        "InstanceCreateTime": datetime(2026, 12, 1, tzinfo=timezone.utc),
    }
    value.update(changes)
    return value


def _automated_backup_record(**changes):
    value = {
        "DbiResourceId": "dbi-123",
        "DBInstanceIdentifier": "db-one",
        "DBInstanceArn": DB_IDENTITY["arn"],
        "InstanceCreateTime": datetime(2026, 12, 1, tzinfo=timezone.utc),
        "BackupRetentionPeriod": 7,
        "Status": "active",
        "TagList": [{"Key": key, "Value": value} for key, value in OWNER.items()],
    }
    value.update(changes)
    return value


def _verified_backup_identity(session):
    session.rds.automated_backups["dbi-123"] = _automated_backup_record()
    handler = DBAutomatedBackupHandler()
    intent = handler.record_for_instance("db-one", json.dumps(DB_IDENTITY), OWNER)
    return handler.capture_identity(
        session, intent.resource_id, intent.identity, json.dumps(DB_IDENTITY))


def _config(**changes):
    config = {
        "Engine": "postgres",
        "EngineVersion": "16.1",
        "DBInstanceClass": "db.t4g.micro",
        "AllocatedStorage": 20,
        "MasterUsername": "admin",
        "DeletionProtection": False,
        "BackupRetentionPeriod": 7,
        "MultiAZ": False,
        "PubliclyAccessible": False,
        "StorageEncrypted": True,
        "accept_cost": True,
        "accept_name_race": True,
    }
    config.update(changes)
    return config


class RDSHandlerTests(unittest.TestCase):
    def test_service_linked_role_is_verified_not_created(self):
        session = FakeSession()
        arn = verify_service_linked_role(session)
        self.assertIn("AWSServiceRoleForRDS", arn)
        self.assertEqual(session.iam.calls, [{"RoleName": "AWSServiceRoleForRDS"}])

    def test_invalid_service_linked_role_blocks_mutation(self):
        session = FakeSession(role_valid=False)
        with self.assertRaisesRegex(ValueError, "service-linked role"):
            verify_service_linked_role(session)
        self.assertEqual(session.rds.calls, [])

    def test_config_requires_cost_race_and_private_encrypted_instance(self):
        self.assertEqual(DBInstanceHandler.validate_config(_config()), _config())
        for invalid in (
            _config(PubliclyAccessible=True),
            _config(StorageEncrypted=False),
            _config(BackupRetentionPeriod=0),
            _config(BackupRetentionPeriod=36),
            _config(accept_cost=False),
            _config(accept_name_race=False),
            {**_config(), "master_password": "must-not-be-persisted"},
        ):
            with self.subTest(config=invalid), self.assertRaises(ValueError):
                DBInstanceHandler.validate_config(invalid)

    def test_preflight_resolves_existing_aws_rds_key_and_orderable_postgres(self):
        session = FakeSession()
        password = "Ephemeral123!"
        prerequisites = DBInstanceHandler.preflight(session, _config(), password)
        self.assertEqual(prerequisites, {"KmsKeyId": KMS_KEY_ARN, "StorageType": "gp2"})
        self.assertNotIn(password, repr(prerequisites))
        self.assertEqual(
            [name for name, _ in session.kms.calls],
            ["list_aliases", "describe_key"])
        self.assertEqual(session.kms.calls[0][1], {"Limit": 100})
        self.assertEqual(session.kms.calls[1][1], {"KeyId": KMS_KEY_ID})
        self.assertEqual(session.rds.calls, [(
            "describe_orderable_db_instance_options", {
                "Engine": "postgres", "EngineVersion": "16.1",
                "DBInstanceClass": "db.t4g.micro", "Vpc": True, "MaxRecords": 1000,
            })])
        self.assertFalse(any(name == "create_db_instance"
                             for name, _ in session.rds.calls))

    def test_preflight_rejects_bad_credentials_and_unsupported_config_before_calls(self):
        bad_inputs = (
            (_config(MasterUsername="bad-user"), "Ephemeral123!"),
            (_config(MasterUsername="rdsadmin"), "Ephemeral123!"),
            (_config(Engine="mysql"), "Ephemeral123!"),
            (_config(AllocatedStorage=19), "Ephemeral123!"),
            (_config(), "bad@password"),
            (_config(), "bad password"),
            (_config(), "short"),
        )
        for config, password in bad_inputs:
            session = FakeSession()
            with self.subTest(config=config, password=password), \
                    self.assertRaises(ValueError) as raised:
                DBInstanceHandler.preflight(session, config, password)
            self.assertNotIn(password, str(raised.exception))
            self.assertEqual(session.kms.calls, [])
            self.assertEqual(session.rds.calls, [])

    def test_preflight_never_describes_unresolved_predefined_kms_alias(self):
        session = FakeSession()
        session.kms.alias_pages[None] = {
            "Aliases": [{"AliasName": "alias/aws/rds"}],
            "Truncated": False,
        }
        with self.assertRaisesRegex(ValueError, "no concrete key target"):
            DBInstanceHandler.preflight(session, _config(), "Ephemeral123!")
        self.assertEqual([name for name, _ in session.kms.calls], ["list_aliases"])
        self.assertEqual(session.rds.calls, [])

    def test_preflight_sanitizes_kms_access_errors_and_rejects_wrong_key_account(self):
        password = "Ephemeral123!"
        session = FakeSession()
        with patch.object(session.kms, "list_aliases",
                          side_effect=_client_error("AccessDeniedException", "ListAliases")):
            with self.assertRaisesRegex(ValueError, "alias could not be listed") as raised:
                DBInstanceHandler.preflight(session, _config(), password)
        self.assertNotIn(password, str(raised.exception))
        self.assertEqual(session.rds.calls, [])

        session = FakeSession()
        session.kms.key_metadata["AWSAccountId"] = "111122223333"
        with self.assertRaisesRegex(ValueError, "not enabled and usable"):
            DBInstanceHandler.preflight(session, _config(), password)
        self.assertEqual(session.rds.calls, [])

    def test_preflight_rejects_wrong_key_and_unorderable_or_unsafe_storage(self):
        disabled = FakeSession()
        disabled.kms.key_metadata["KeyState"] = "Disabled"
        with self.assertRaisesRegex(ValueError, "not enabled"):
            DBInstanceHandler.preflight(disabled, _config(), "Ephemeral123!")
        self.assertEqual(disabled.rds.calls, [])

        for changes in (
            {"StorageType": "gp3"},
            {"MinStorageSize": 21},
            {"MaxStorageSize": 19},
            {"Vpc": False},
            {"SupportsStorageEncryption": False},
        ):
            session = FakeSession()
            session.rds.orderable_pages[None]["OrderableDBInstanceOptions"][0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                DBInstanceHandler.preflight(session, _config(), "Ephemeral123!")
        session = FakeSession()
        session.rds.orderable_pages[None]["OrderableDBInstanceOptions"][0][
            "MultiAZCapable"] = False
        with self.assertRaisesRegex(ValueError, "failed safety checks"):
            DBInstanceHandler.preflight(
                session, _config(MultiAZ=True), "Ephemeral123!")

    def test_preflight_paginates_kms_aliases_and_orderable_options(self):
        session = FakeSession()
        session.kms.alias_pages = {
            None: {"Aliases": [], "Truncated": True, "NextMarker": "kms-2"},
            "kms-2": {
                "Aliases": [{"AliasName": "alias/aws/rds", "TargetKeyId": KMS_KEY_ID}],
                "Truncated": False,
            },
        }
        option = dict(session.rds.orderable_pages[None]["OrderableDBInstanceOptions"][0])
        session.rds.orderable_pages = {
            None: {"OrderableDBInstanceOptions": [], "Marker": "rds-2"},
            "rds-2": {"OrderableDBInstanceOptions": [option]},
        }
        self.assertEqual(
            DBInstanceHandler.preflight(session, _config(), "Ephemeral123!")["KmsKeyId"],
            KMS_KEY_ARN)
        self.assertEqual(
            [params.get("Marker") for name, params in session.kms.calls
             if name == "list_aliases"],
            [None, "kms-2"])
        self.assertEqual(
            [params.get("Marker") for name, params in session.rds.calls
             if name == "describe_orderable_db_instance_options"],
            [None, "rds-2"])

    def test_preflight_pagination_limits_fail_closed(self):
        with patch("aws_cli.handlers.rds._MAX_KMS_ALIAS_PAGES", 2):
            session = FakeSession()
            session.kms.alias_pages = {
                None: {"Aliases": [], "Truncated": True, "NextMarker": "kms-2"},
                "kms-2": {"Aliases": [], "Truncated": True, "NextMarker": "kms-3"},
            }
            with self.assertRaisesRegex(ValueError, "bounded page limit"):
                DBInstanceHandler.preflight(session, _config(), "Ephemeral123!")
            self.assertEqual(len(session.kms.calls), 2)
            self.assertEqual(session.rds.calls, [])

        with patch("aws_cli.handlers.rds._MAX_ORDERABLE_OPTION_PAGES", 2):
            session = FakeSession()
            session.rds.orderable_pages = {
                None: {"OrderableDBInstanceOptions": [], "Marker": "rds-2"},
                "rds-2": {"OrderableDBInstanceOptions": [], "Marker": "rds-3"},
            }
            with self.assertRaisesRegex(ValueError, "bounded page limit"):
                DBInstanceHandler.preflight(session, _config(), "Ephemeral123!")

    def test_create_and_observed_identity_require_exact_encryption_prerequisites(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        handler = DBInstanceHandler()
        self.assertTrue(handler.matches_identity(
            session, "db-one", json.dumps(DB_IDENTITY)))
        for changes in (
            {"KmsKeyId": KMS_KEY_ARN + "-other"},
            {"StorageType": "gp3"},
        ):
            session.rds.instances["db-one"].update(changes)
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "evidence"):
                handler.matches_identity(session, "db-one", json.dumps(DB_IDENTITY))
            session.rds.instances["db-one"].update(_instance_record())
        session.rds.instances["db-one"]["Iops"] = 12000
        self.assertFalse(handler.matches_identity(session, "db-one", json.dumps(DB_IDENTITY)))

    def test_incomplete_empty_rds_pages_never_claim_resources_absent(self):
        session = FakeSession()
        session.rds.response_markers = {
            "describe_db_instances": "next-instance",
            "describe_db_snapshots": "next-snapshot",
            "describe_db_subnet_groups": "next-subnet-group",
            "describe_db_instance_automated_backups": "next-backup",
        }
        probes = (
            (DBInstanceHandler(), "missing-db"),
            (DBSnapshotHandler(), "missing-snapshot"),
            (DBSubnetGroupHandler(), "missing-subnet-group"),
            (DBAutomatedBackupHandler(), "missing-dbi"),
        )
        for handler, resource_id in probes:
            with self.subTest(kind=handler.kind), \
                    self.assertRaisesRegex(ValueError, "listing is incomplete"):
                self.assertFalse(handler.exists(session, resource_id))

    def test_bundle_and_batch_tag_preflight_validates_every_resource_before_mutation(self):
        tags = validate_rds_bundle_tags({"vpc": OWNER, "db": OWNER})
        self.assertEqual(tags["db"], OWNER)
        updated = validate_rds_tag_batch(
            {"db": OWNER, "snapshot": OWNER}, {"purpose": "offline-test"})
        self.assertEqual(updated["db"]["purpose"], "offline-test")
        for changes in ({"run-id": "different"}, {"password": "nope"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_rds_tag_batch({"db": OWNER}, changes)
        with self.assertRaises(ValueError):
            validate_rds_bundle_tags({"one": OWNER, "two": dict(OWNER, **{"run-id": "other"})})

    def test_subnet_group_requires_distinct_private_subnets_and_no_mutation_on_bad_plan(self):
        session = FakeSession()
        handler = DBSubnetGroupHandler()
        with self.assertRaises(ValueError):
            handler.create_configured(session, "db-subnet", OWNER, {
                "vpc": Dependency("vpc", "vpc-1"),
                "subnet": Dependency("subnet", "subnet-a"),
            }, {"accept_subnet_group_name_race": True})
        self.assertFalse(any(name == "create_db_subnet_group"
                             for name, _ in session.rds.calls))

    def test_subnet_group_requires_explicit_per_create_race_approval(self):
        handler = DBSubnetGroupHandler()
        self.assertEqual(
            handler.validate_config({"accept_subnet_group_name_race": True}),
            {"accept_subnet_group_name_race": True})
        with self.assertRaises(ValueError):
            handler.validate_config({"accept_subnet_group_name_race": False})
        with self.assertRaisesRegex(ValueError, "per-create"):
            handler.create(object(), "db-subnet", OWNER, {})

    def test_existing_role_is_required_before_subnet_group_mutation(self):
        session = FakeSession(role_valid=False)
        with self.assertRaisesRegex(ValueError, "service-linked role"):
            DBSubnetGroupHandler().create_configured(
                session, "db-subnet", OWNER, {
                    "vpc": Dependency("vpc", "vpc-1"),
                    "subnet-a": Dependency("subnet", "subnet-a"),
                    "subnet-b": Dependency("subnet", "subnet-b"),
                }, {"accept_subnet_group_name_race": True})
        self.assertFalse(any(name == "create_db_subnet_group"
                             for name, _ in session.rds.calls))

    def test_subnet_group_create_returns_receipt_without_post_create_read(self):
        session = FakeSession()
        receipt = DBSubnetGroupHandler().create_configured(
            session, "db-subnet", OWNER, {
                "vpc": Dependency("vpc", "vpc-1"),
                "subnet-a": Dependency("subnet", "subnet-a"),
                "subnet-b": Dependency("subnet", "subnet-b"),
            }, {"accept_subnet_group_name_race": True})
        self.assertEqual(receipt.resource_id, "db-subnet")
        self.assertEqual(len([c for c in session.rds.calls
                              if c[0] == "create_db_subnet_group"]), 1)
        self.assertEqual(session.iam.calls, [{"RoleName": "AWSServiceRoleForRDS"}])

    def test_create_requires_exact_prerequisite_arn_and_gp2_value(self):
        for prerequisites in (
            {"KmsKeyId": "alias/aws/rds", "StorageType": "gp2"},
            {"KmsKeyId": KMS_KEY_ARN, "StorageType": "gp3"},
            {"KmsKeyId": KMS_KEY_ARN.replace("us-east-1", "us-west-2"),
             "StorageType": "gp2"},
        ):
            session = FakeSession()
            with self.subTest(prerequisites=prerequisites), \
                    self.assertRaises(ValueError):
                DBInstanceHandler().create_configured(
                    session, "db-new", OWNER, {}, _config(), "run-1",
                    "Ephemeral123!", prerequisites)
            self.assertEqual(session.rds.calls, [])
            self.assertEqual(session.iam.calls, [])

    def test_instance_create_request_is_private_and_password_is_ephemeral(self):
        session = FakeSession()
        dependencies = {
            "group": Dependency("rds-db-subnet-group", "db-subnet"),
            "sg": Dependency("security-group", "sg-1"),
        }
        session.rds.subnet_groups["db-subnet"] = {
            "DBSubnetGroupName": "db-subnet",
            "DBSubnetGroupArn": "arn:aws:rds:us-east-1:325880643273:subgrp:db-subnet",
            "SubnetGroupStatus": "Complete",
            "VpcId": "vpc-1",
            "Subnets": [{"SubnetIdentifier": "subnet-a"},
                        {"SubnetIdentifier": "subnet-b"}],
        }
        session.rds.tags[session.rds.subnet_groups["db-subnet"]["DBSubnetGroupArn"]] = OWNER
        password = "Ephemeral123!"
        prerequisites = DBInstanceHandler.preflight(session, _config(), password)
        receipt = DBInstanceHandler().create_configured(
            session, "db-new", OWNER, dependencies, _config(), "run-1", password,
            prerequisites)
        call = next(params for name, params in session.rds.calls
                    if name == "create_db_instance")
        validate_parameters(
            call, get_session().get_service_model("rds").operation_model("CreateDBInstance").input_shape)
        self.assertEqual(call["MasterUserPassword"], password)
        self.assertFalse(call["PubliclyAccessible"])
        self.assertTrue(call["StorageEncrypted"])
        self.assertTrue(call["CopyTagsToSnapshot"])
        self.assertFalse(call["ManageMasterUserPassword"])
        self.assertEqual(call["BackupRetentionPeriod"], 7)
        self.assertEqual(call["KmsKeyId"], KMS_KEY_ARN)
        self.assertEqual(call["StorageType"], "gp2")
        self.assertNotIn("Iops", call)
        self.assertNotIn(password, receipt.identity)
        evidence = json.loads(receipt.identity)
        self.assertEqual(evidence["kms_key_id"], KMS_KEY_ARN)
        self.assertEqual(evidence["storage_type"], "gp2")
        self.assertIsNone(evidence["iops"])
        self.assertEqual(receipt.resource_id, "db-new")
        self.assertEqual(session.rds.calls[-1][0], "create_db_instance")
        with self.assertRaisesRegex(ValueError, "ID is not yet available"):
            DBAutomatedBackupHandler.record_for_instance(
                "db-new", receipt.identity, dict(OWNER, **{"run-id": "run-1"}))

    def test_dependency_ownership_mismatch_blocks_instance_create(self):
        session = FakeSession()
        session.rds.subnet_groups["db-subnet"] = {
            "DBSubnetGroupName": "db-subnet",
            "DBSubnetGroupArn": "arn:aws:rds:us-east-1:325880643273:subgrp:db-subnet",
            "SubnetGroupStatus": "Complete", "VpcId": "vpc-1",
            "Subnets": [{"SubnetIdentifier": "subnet-a"},
                        {"SubnetIdentifier": "subnet-b"}],
        }
        session.rds.tags["arn:aws:rds:us-east-1:325880643273:subgrp:db-subnet"] = dict(
            OWNER, **{"run-id": "another-run"})
        prerequisites = DBInstanceHandler.preflight(session, _config(), "Ephemeral123!")
        with self.assertRaisesRegex(ValueError, "ownership"):
            DBInstanceHandler().create_configured(
                session, "db-new", OWNER, {
                    "group": Dependency("rds-db-subnet-group", "db-subnet"),
                    "sg": Dependency("security-group", "sg-1"),
                }, _config(), "run-1", "Ephemeral123!", prerequisites)
        self.assertFalse(any(name == "create_db_instance"
                             for name, _ in session.rds.calls))

    def test_tag_update_and_readback_use_rds_tag_api(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        session.rds.tags[DB_IDENTITY["arn"]] = dict(OWNER)
        handler = DBInstanceHandler()
        handler.update_tags(session, "db-one", {"purpose": "test"})
        self.assertEqual(handler.read_tags(session, "db-one")["purpose"], "test")
        self.assertTrue(any(name == "add_tags_to_resource"
                            for name, _ in session.rds.calls))

    def test_instance_identity_capture_and_deletion_state_are_generation_checked(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        handler = DBInstanceHandler()
        self.assertTrue(handler.matches_identity(
            session, "db-one", json.dumps(DB_IDENTITY)))
        session.rds.instances["db-one"]["DBInstanceStatus"] = "deleting"
        self.assertTrue(handler.matches_deletion_identity(
            session, "db-one", json.dumps(DB_IDENTITY)))
        session.rds.instances["db-one"]["DbiResourceId"] = "dbi-replacement"
        with self.assertRaisesRegex(ValueError, "evidence"):
            handler.matches_deletion_identity(
                session, "db-one", json.dumps(DB_IDENTITY))
        session.rds.instances["db-one"]["DbiResourceId"] = DB_IDENTITY["dbi_resource_id"]
        session.rds.instances["db-one"]["DBInstanceStatus"] = "available"
        session.rds.instances["db-one"]["InstanceCreateTime"] = datetime(
            2026, 12, 2, tzinfo=timezone.utc)
        with self.assertRaisesRegex(ValueError, "evidence"):
            handler.matches_identity(session, "db-one", json.dumps(DB_IDENTITY))

    def test_automated_backup_child_is_checkpointable_then_generation_verified_without_arn(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        initial_source = dict(DB_IDENTITY, instance_create_time=None, arn=None)
        backup_handler = DBAutomatedBackupHandler()
        intent = backup_handler.record_for_instance(
            "db-one", json.dumps(initial_source), OWNER)
        self.assertEqual(intent.resource_id, "dbi-123")
        self.assertFalse(json.loads(intent.identity)["verified"])
        self.assertFalse(any(name == "describe_db_instance_automated_backups"
                             for name, _ in session.rds.calls))

        session.rds.automated_backups["dbi-123"] = _automated_backup_record()
        verified = backup_handler.capture_identity(
            session, intent.resource_id, intent.identity, json.dumps(DB_IDENTITY))
        observed = json.loads(verified)
        self.assertTrue(observed["verified"])
        self.assertIsNone(observed["backup_arn"])
        self.assertEqual(observed["source_instance_arn"], DB_IDENTITY["arn"])
        self.assertEqual(observed["source_instance_create_time"],
                         DB_IDENTITY["instance_create_time"])
        self.assertTrue(backup_handler.matches_identity(
            session, intent.resource_id, verified))
        session.rds.automated_backups["dbi-123"].pop("TagList")
        self.assertEqual(backup_handler.read_tags(session, "dbi-123"), {})
        self.assertTrue(backup_handler.exists(session, "dbi-123"))

    def test_automated_backup_not_found_wire_code_and_access_errors(self):
        session = FakeSession()
        handler = DBAutomatedBackupHandler()
        operation = "DescribeDBInstanceAutomatedBackups"
        for code in ("DBInstanceAutomatedBackupNotFound", "DBInstanceAutomatedBackupNotFoundFault"):
            with self.subTest(code=code), patch.object(
                    session.rds, "describe_db_instance_automated_backups",
                    side_effect=_client_error(code, operation)):
                self.assertFalse(handler.exists(session, "dbi-123"))
        with patch.object(session.rds, "describe_db_instance_automated_backups",
                          side_effect=_client_error("AccessDenied", operation)):
            with self.assertRaises(ClientError):
                handler.exists(session, "dbi-123")

    def test_automated_backup_requires_exact_instance_create_time(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        session.rds.automated_backups["dbi-123"] = _automated_backup_record(
            InstanceCreateTime=None)
        intent = DBAutomatedBackupHandler.record_for_instance(
            "db-one", json.dumps(DB_IDENTITY), OWNER)
        with self.assertRaisesRegex(ValueError, "generation"):
            DBAutomatedBackupHandler().capture_identity(
                session, intent.resource_id, intent.identity, json.dumps(DB_IDENTITY))

    def test_backup_creation_time_accepts_truncated_seconds_only(self):
        session = FakeSession()
        source = dict(DB_IDENTITY, instance_create_time="2026-12-01T00:00:00.157000+00:00")
        session.rds.instances["db-one"] = _instance_record(
            InstanceCreateTime=datetime(2026, 12, 1, 0, 0, 0, 157000, tzinfo=timezone.utc))
        session.rds.automated_backups["dbi-123"] = _automated_backup_record()
        handler = DBAutomatedBackupHandler()
        intent = handler.record_for_instance("db-one", json.dumps(source), OWNER)
        identity = handler.capture_identity(session, intent.resource_id, intent.identity, json.dumps(source))
        self.assertEqual(source["instance_create_time"], json.loads(identity)["source_instance_create_time"])
        self.assertTrue(handler.matches_identity(session, intent.resource_id, identity))
        for timestamp in (
            datetime(2026, 12, 1, 0, 0, 1, tzinfo=timezone.utc),
            datetime(2026, 12, 1, 0, 0, 0, 158000, tzinfo=timezone.utc),
            datetime(2026, 12, 1),
        ):
            session.rds.automated_backups["dbi-123"]["InstanceCreateTime"] = timestamp
            with self.subTest(timestamp=timestamp), self.assertRaisesRegex(ValueError, "generation"):
                handler.matches_identity(session, intent.resource_id, identity)

    def test_backup_arn_is_not_assumed_to_be_source_instance_arn(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        session.rds.automated_backups["dbi-123"] = _automated_backup_record(
            DBInstanceArn="arn:aws:rds:us-east-1:325880643273:auto-backup:backup-1")
        handler = DBAutomatedBackupHandler()
        intent = handler.record_for_instance("db-one", json.dumps(DB_IDENTITY), OWNER)
        identity = handler.capture_identity(
            session, intent.resource_id, intent.identity, json.dumps(DB_IDENTITY))
        self.assertTrue(handler.matches_identity(session, intent.resource_id, identity))
        session.rds.automated_backups["dbi-123"]["DBInstanceArn"] = "different"
        with self.assertRaisesRegex(ValueError, "ARN changed"):
            handler.matches_identity(session, intent.resource_id, identity)

    def test_instance_delete_requires_checkpointed_automated_backup_identity(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        session.rds.automated_backups["dbi-123"] = _automated_backup_record()
        intent = DBAutomatedBackupHandler.record_for_instance(
            "db-one", json.dumps(DB_IDENTITY), OWNER)
        with self.assertRaisesRegex(ValueError, "not verified for this instance"):
            DBInstanceHandler().delete_with_final_snapshot(
                session, "db-one", json.dumps(DB_IDENTITY), "db-one-final",
                intent.identity)
        self.assertFalse(any(name == "delete_db_instance"
                             for name, _ in session.rds.calls))

    def test_create_snapshot_returns_unverified_receipt_before_any_describe(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        session.rds.tags[DB_IDENTITY["arn"]] = OWNER
        receipt = DBSnapshotHandler().create_from_tracked_instance(
            session, "snapshot-new", OWNER, "db-one", json.dumps(DB_IDENTITY))
        evidence = json.loads(receipt.identity)
        self.assertEqual(receipt.resource_id, "snapshot-new")
        self.assertIsNone(evidence["snapshot_create_time"])
        self.assertEqual(evidence["create_response"]["Status"], "creating")
        create_index = next(i for i, (name, _) in enumerate(session.rds.calls)
                            if name == "create_db_snapshot")
        self.assertFalse(any(name == "describe_db_snapshots"
                             for name, _ in session.rds.calls[create_index + 1:]))

    def test_snapshot_identity_captured_only_after_available_describe(self):
        session = FakeSession()
        session.rds.snapshots["snapshot-new"] = {
            "DBSnapshotIdentifier": "snapshot-new",
            "DBSnapshotArn": "arn:aws:rds:us-east-1:325880643273:snapshot:snapshot-new",
            "DBInstanceIdentifier": "db-one",
            "DbiResourceId": "dbi-123",
            "SnapshotCreateTime": datetime(2026, 12, 1, tzinfo=timezone.utc),
            "Status": "available",
        }
        initial = {
            "snapshot_id": "snapshot-new", "snapshot_arn": None,
            "source_instance_id": "db-one", "source_dbi_resource_id": "dbi-123",
            "snapshot_create_time": None, "create_response": {"Status": "creating"},
        }
        captured = json.loads(DBSnapshotHandler().capture_identity(
            session, "snapshot-new", json.dumps(initial)))
        self.assertEqual(captured["snapshot_arn"].rsplit(":", 1)[-1], "snapshot-new")
        self.assertIn("create_response", captured)

    def test_unavailable_snapshot_identity_is_pending(self):
        session = FakeSession()
        session.rds.snapshots["snapshot-new"] = {
            "DBSnapshotIdentifier": "snapshot-new", "Status": "creating",
        }
        with self.assertRaisesRegex(ValueError, "not available"):
            DBSnapshotHandler().capture_identity(session, "snapshot-new", json.dumps({
                "snapshot_id": "snapshot-new",
                "source_instance_id": "db-one",
                "source_dbi_resource_id": "dbi-123",
            }))

    def test_delete_uses_final_snapshot_and_never_disables_protection(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        handler = DBInstanceHandler()
        acknowledgement = handler.delete_with_final_snapshot(
            session, "db-one", json.dumps(DB_IDENTITY), "db-one-final",
            _verified_backup_identity(session))
        call = next(params for name, params in session.rds.calls
                    if name == "delete_db_instance")
        self.assertFalse(call["SkipFinalSnapshot"])
        self.assertTrue(call["DeleteAutomatedBackups"])
        self.assertEqual(call["FinalDBSnapshotIdentifier"], "db-one-final")
        self.assertEqual(acknowledgement["DBInstanceStatus"], "deleting")
        self.assertEqual(acknowledgement["FinalDBSnapshotIdentifier"], "db-one-final")
        self.assertEqual(acknowledgement["DbiResourceId"], "dbi-123")
        self.assertFalse(DBAutomatedBackupHandler().exists(session, "dbi-123"))
        self.assertTrue(DBAutomatedBackupHandler().wait_until_absent(session, "dbi-123"))
        self.assertTrue(any(name == "describe_db_instance_automated_backups" and
                            params == {"DbiResourceId": "dbi-123"}
                            for name, params in session.rds.calls))

    def test_delete_protection_blocks_before_delete_request(self):
        session = FakeSession()
        protected = _instance_record(DeletionProtection=True)
        session.rds.instances["db-one"] = protected
        identity = dict(DB_IDENTITY, deletion_protection=True)
        with self.assertRaisesRegex(ValueError, "protection"):
            DBInstanceHandler().delete_with_final_snapshot(
                session, "db-one", json.dumps(identity), "db-one-final", "{}")
        self.assertFalse(any(name == "delete_db_instance"
                             for name, _ in session.rds.calls))

    def test_existing_final_snapshot_blocks_instance_delete(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record()
        session.rds.snapshots["db-one-final"] = {
            "DBSnapshotIdentifier": "db-one-final", "Status": "available",
        }
        with self.assertRaisesRegex(ValueError, "already exists"):
            DBInstanceHandler().delete_with_final_snapshot(
                session, "db-one", json.dumps(DB_IDENTITY), "db-one-final",
                _verified_backup_identity(session))
        self.assertFalse(any(name == "delete_db_instance"
                             for name, _ in session.rds.calls))

    def test_final_snapshot_requires_exact_source_and_inherited_owner_tags(self):
        session = FakeSession()
        arn = "arn:aws:rds:us-east-1:325880643273:snapshot:db-one-final"
        session.rds.snapshots["db-one-final"] = {
            "DBSnapshotIdentifier": "db-one-final", "DBSnapshotArn": arn,
            "DBInstanceIdentifier": "db-one", "DbiResourceId": "dbi-123",
            "SnapshotCreateTime": datetime(2026, 12, 1, tzinfo=timezone.utc),
            "Status": "available",
        }
        session.rds.tags[arn] = OWNER
        deletion_receipt = {
            "DBInstanceIdentifier": "db-one",
            "DBInstanceArn": DB_IDENTITY["arn"],
            "DbiResourceId": "dbi-123",
            "DBInstanceStatus": "deleting",
            "FinalDBSnapshotIdentifier": "db-one-final",
        }
        receipt = DBSnapshotHandler().capture_final_snapshot(
            session, "db-one-final", "db-one", json.dumps(DB_IDENTITY),
            deletion_receipt, OWNER)
        self.assertEqual(receipt.resource_id, "db-one-final")
        session.rds.snapshots["db-one-final"]["DbiResourceId"] = "dbi-other"
        with self.assertRaisesRegex(ValueError, "generation"):
            DBSnapshotHandler().capture_final_snapshot(
                session, "db-one-final", "db-one", json.dumps(DB_IDENTITY),
                deletion_receipt, OWNER)

    def test_waiter_fails_closed_on_timeout_and_unknown_state(self):
        session = FakeSession()
        session.rds.instances["db-one"] = _instance_record(DBInstanceStatus="creating")
        handler = DBInstanceHandler()
        with patch("aws_cli.handlers.rds.monotonic", side_effect=[0, 2]), \
                patch("aws_cli.handlers.rds.sleep"):
            with self.assertRaisesRegex(ValueError, "timed out"):
                handler.wait_until_available(session, "db-one", 1)
        session.rds.instances["db-one"]["DBInstanceStatus"] = "failed"
        with self.assertRaisesRegex(ValueError, "uncertain state"):
            handler.wait_until_available(session, "db-one")

    def test_snapshot_deletion_identity_accepts_only_known_deleting_state(self):
        session = FakeSession()
        snapshot = {
            "DBSnapshotIdentifier": "snapshot-new",
            "DBSnapshotArn": "arn:aws:rds:us-east-1:325880643273:snapshot:snapshot-new",
            "DBInstanceIdentifier": "db-one",
            "DbiResourceId": "dbi-123",
            "SnapshotCreateTime": "2026-12-01T00:00:00+00:00",
            "Status": "deleting",
        }
        session.rds.snapshots["snapshot-new"] = snapshot
        identity = {
            "snapshot_id": "snapshot-new", "snapshot_arn": snapshot["DBSnapshotArn"],
            "source_instance_id": "db-one", "source_dbi_resource_id": "dbi-123",
            "snapshot_create_time": snapshot["SnapshotCreateTime"],
        }
        self.assertTrue(DBSnapshotHandler().matches_deletion_identity(
            session, "snapshot-new", json.dumps(identity)))
        snapshot["Status"] = "copying"
        with self.assertRaisesRegex(ValueError, "uncertain state"):
            DBSnapshotHandler().matches_deletion_identity(
                session, "snapshot-new", json.dumps(identity))


if __name__ == "__main__":
    unittest.main()
