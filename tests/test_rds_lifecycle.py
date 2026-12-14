"""Offline tests for RDS orchestration checkpoints and cleanup."""

import shutil
import unittest
import uuid
import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError

from aws_cli import executor, manifests, rds_executor
from aws_cli.handlers import rds
from aws_cli.models import CreatedResource, Dependency
from tests.test_rds_handlers import (
    DB_IDENTITY, FakeSession, _automated_backup_record, _client_error, _instance_record,
)

ACCOUNT = "325880643273"
CONFIG = {
    "Engine": "postgres", "EngineVersion": "16.3", "DBInstanceClass": "db.t3.micro",
    "AllocatedStorage": 20, "MasterUsername": "admin", "DeletionProtection": False,
    "BackupRetentionPeriod": 7, "MultiAZ": False, "PubliclyAccessible": False,
    "StorageEncrypted": True, "accept_cost": True, "accept_name_race": True,
    "accept_subnet_group_name_race": True,
    "master_password": "test-password-only",
}
OWNER = {"team": "omnitrix", "managed-by": "aws-resource-tool",
         "created-by": "test", "run-id": "test-run"}


class Session:
    region_name = "us-east-1"


class FakeHandler:
    def __init__(self, kind, events, records):
        self.kind, self.events, self.records = kind, events, records
        self.fail_create = False
        self.fail_delete = False
        self.wait_hook = None
        self.backup_stays = False

    def validate_config(self, config):
        if set(config) != rds_executor.INSTANCE_KEYS - {"accept_subnet_group_name_race"} or \
                config["PubliclyAccessible"] is not False or \
                config["StorageEncrypted"] is not True or any(
                    config[key] is not True for key in rds_executor.RISK_KEYS):
            raise ValueError("Invalid config")

    def _create(self, name, tags):
        self.events.append(("create", self.kind))
        if self.fail_create:
            raise TimeoutError("unknown create")
        resource_id = name
        identity = (json.dumps({"id": resource_id, "dbi_resource_id": f"dbi-{resource_id}",
                                "arn": f"arn:{resource_id}", "instance_create_time": "2026-01-01",
                                "backup_retention_period": 7})
                    if self.kind == "rds-db-instance" else f"identity:{resource_id}")
        self.records[resource_id] = {"tags": dict(tags), "identity": identity}
        return CreatedResource(resource_id, identity)

    def create(self, session, name, tags, dependencies):
        return self._create(name, tags)

    def create_in_zone(self, session, name, tags, dependencies, zone, cidr):
        self.events.append(("zone", zone))
        return self._create(name, tags)

    def verify_zone(self, session, resource_id, zone):
        pass

    def preflight(self, session, config, password):
        if password != CONFIG["master_password"]:
            raise ValueError("Invalid ephemeral password")
        return {"KmsKeyId": "arn:aws:kms:us-east-1:325880643273:key/existing", "StorageType": "gp2"}

    def create_configured(self, session, name, tags, dependencies, config, token=None, password=None,
                          prerequisites=None):
        if self.kind == rds_executor.SUBNET_GROUP:
            if config != {"accept_subnet_group_name_race": True}:
                raise ValueError("Missing subnet-group race acceptance")
            return self._create(name, tags)
        if set(dep.kind for dep in dependencies.values()) != {"security-group", rds_executor.SUBNET_GROUP}:
            raise ValueError("Invalid instance dependencies")
        if "master_password" in config or password != CONFIG["master_password"]:
            raise ValueError("Password was not kept separate")
        if prerequisites != self.preflight(session, config, password):
            raise ValueError("External prerequisites were not preserved")
        return self._create(name, tags)

    def create_from_tracked_instance(self, session, name, tags, source_resource_id, source_identity):
        if source_resource_id not in self.records or \
                self.records[source_resource_id]["identity"] != source_identity:
            raise ValueError("Bad source")
        self.events.append(("source", source_resource_id))
        return self._create(name, tags)

    def wait_until_available(self, session, resource_id, timeout_seconds):
        if self.wait_hook:
            self.wait_hook(resource_id)

    def capture_identity(self, session, resource_id, identity, source_identity=None):
        return identity

    def state(self, session, resource_id):
        return "available" if resource_id in self.records else "absent"

    def exists(self, session, resource_id):
        return resource_id in self.records

    def matches_identity(self, session, resource_id, identity):
        return self.records.get(resource_id, {}).get("identity") == identity

    matches_deletion_identity = matches_identity

    def read_tags(self, session, resource_id):
        return dict(self.records[resource_id]["tags"])

    def update_tags(self, session, resource_id, changes):
        for key, value in changes.items():
            if value is None:
                self.records[resource_id]["tags"].pop(key, None)
            else:
                self.records[resource_id]["tags"][key] = value

    def delete(self, session, resource_id):
        self.events.append(("delete", self.kind))
        if self.fail_delete:
            raise TimeoutError("unknown delete")
        del self.records[resource_id]

    def delete_with_final_snapshot(self, session, resource_id, identity, name, automated_backup_identity):
        self.events.append(("delete", self.kind))
        if self.fail_delete:
            raise TimeoutError("unknown delete")
        self.records[name] = {"tags": dict(self.records[resource_id]["tags"]),
                              "identity": f"identity:{name}"}
        backup_id = f"dbi-{resource_id}"
        if not self.backup_stays:
            del self.records[backup_id]
        del self.records[resource_id]
        return {"DBInstanceIdentifier": resource_id, "DBInstanceArn": "arn:db",
                "DbiResourceId": backup_id, "DBInstanceStatus": "deleting",
                "FinalDBSnapshotIdentifier": name}

    def record_for_instance(self, instance_id, initial_identity, ownership_tags):
        source = json.loads(initial_identity)
        resource_id = source["dbi_resource_id"]
        identity = json.dumps({"dbi_resource_id": resource_id, "source_instance_id": instance_id,
                               "source_instance_arn": source["arn"],
                               "source_instance_create_time": source["instance_create_time"],
                               "backup_retention_period": source["backup_retention_period"], "verified": True})
        self.records[resource_id] = {"tags": {}, "identity": identity}
        return CreatedResource(resource_id, identity)

    def capture_final_snapshot(self, session, snapshot_id, source_resource_id,
                               source_identity, deletion_receipt, expected_ownership_tags):
        if self.read_tags(session, snapshot_id) != expected_ownership_tags:
            raise ValueError("Snapshot ownership mismatch")
        return CreatedResource(snapshot_id, self.records[snapshot_id]["identity"])


class RDSLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path("tests") / (".rds-lifecycle-" + uuid.uuid4().hex)
        self.root.mkdir()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.session = Session()
        self.events = []
        self.records = {}
        self.handlers = {kind: FakeHandler(kind, self.events, self.records) for kind in (
            "vpc", "subnet", "security-group", rds_executor.SUBNET_GROUP,
            rds_executor.AUTOMATED_BACKUP, *rds_executor.KINDS)}
        self.patches = [
            patch.object(executor, "handler_for", side_effect=self.handlers.__getitem__),
            patch.object(executor, "guard", return_value={"Account": ACCOUNT, "Arn": "arn:test"}),
            patch.object(executor.ApplicationLoadBalancerHandler, "availability_zones",
                         return_value=["us-east-1a", "us-east-1b"]),
            patch.object(executor, "sleep"),
            patch("aws_cli.handlers.rds.verify_service_linked_role", return_value="arn:role"),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def create(self, kind="rds-db-instance", config=None):
        plan = rds_executor.plan_for(kind)
        with manifests.locked(self.root):
            return executor.create(self.session, self.root, [item.kind for item in plan], {},
                                   plan=plan, bundle=CONFIG.copy() if config is None else config)

    def test_create_private_graph_and_checkpoint_without_password(self):
        def verify_checkpoint(resource_id):
            manifest = manifests.inventory(self.root)[0]
            record = next(item for item in manifest["resources"] if item.get("id") == resource_id)
            self.assertEqual("UNVERIFIED", record["status"])
            self.assertEqual("gp2", record["external_prerequisites"]["StorageType"])
            self.assertIn(":kms:", record["external_prerequisites"]["KmsKeyId"])
            self.assertTrue(any(item.get("automated_backup") and item["status"] == "UNVERIFIED"
                                for item in manifest["resources"]))
            self.assertNotIn(CONFIG["master_password"], (self.root / (manifest["run_id"] + ".json")).read_text())

        self.handlers["rds-db-instance"].wait_hook = verify_checkpoint
        run = self.create()
        manifest = manifests.load(self.root, run)
        self.assertEqual(7, len(manifest["resources"]))
        self.assertTrue(all(item["status"] == "ACTIVE" for item in manifest["resources"]))
        self.assertEqual([("zone", "us-east-1a"), ("zone", "us-east-1b")],
                         [event for event in self.events if event[0] == "zone"])

    def test_backup_intent_is_durable_before_db_create_and_on_timeout(self):
        handler = self.handlers["rds-db-instance"]

        def uncertain(*args):
            manifest = manifests.inventory(self.root)[0]
            parent = next(item for item in manifest["resources"] if item["type"] == "rds-db-instance")
            backup = next(item for item in manifest["resources"] if item.get("automated_backup"))
            self.assertEqual("CREATING", parent["status"])
            self.assertEqual("CREATING", backup["status"])
            self.assertIsNone(backup["id"])
            self.assertEqual([parent["key"]], backup["dependencies"])
            self.assertEqual(parent["key"], backup["managed_parent"])
            raise TimeoutError("unknown instance creation")

        with patch.object(handler, "create_configured", side_effect=uncertain):
            with self.assertRaises(TimeoutError):
                self.create()
        pending = manifests.inventory(self.root)[0]
        _, unresolved = executor.recover(self.session, self.root, pending["run_id"])
        self.assertTrue(unresolved)
        backup = next(item for item in manifests.load(self.root, pending["run_id"])["resources"]
                      if item.get("automated_backup"))
        self.assertEqual("CREATING", backup["status"])
        self.assertIsNone(backup["id"])

    def test_real_backup_handler_integrates_with_manifest_checkpoints(self):
        session = FakeSession()
        run_id = str(uuid.uuid4())
        owner = dict(OWNER, **{"run-id": run_id})
        identity = dict(DB_IDENTITY, creation_token=run_id)
        parent = {
            "key": "parent", "id": "db-one", "creation_identity": json.dumps(identity),
            "ownership_tags": owner,
        }
        backup = {
            "key": "backup", "id": None, "managed_parent": "parent",
            "automated_backup": True, "status": "CREATING", "created": False,
            "dependencies": ["parent"], "ownership_tags": owner,
        }
        manifest = {"run_id": run_id, "account": ACCOUNT, "region": "us-east-1",
                    "resources": [parent, backup]}
        session.rds.instances["db-one"] = _instance_record()
        session.rds.automated_backups["dbi-123"] = _automated_backup_record(TagList=[])
        real_backup = rds.DBAutomatedBackupHandler()
        with patch.object(executor, "handler_for", return_value=real_backup):
            rds_executor._record_backup(self.root, manifest, parent)
            self.assertEqual("UNVERIFIED", backup["status"])
            self.assertEqual("dbi-123", backup["id"])
            rds_executor._activate_backup(session, self.root, manifest, parent, backup)
        self.assertEqual("ACTIVE", backup["status"])
        self.assertTrue(json.loads(backup["creation_identity"])["verified"])

    def test_real_handlers_checkpoint_final_snapshot_before_cleanup(self):
        session = FakeSession()
        run_id = str(uuid.uuid4())
        owner = dict(OWNER, **{"run-id": run_id})
        identity = dict(DB_IDENTITY, creation_token=run_id)
        parent = {
            "key": "parent", "id": "db-one", "name": "db-one", "type": "rds-db-instance",
            "status": "ACTIVE", "created": True, "dependencies": [],
            "creation_identity": json.dumps(identity), "ownership_tags": owner,
            "bundle_config": {"DeletionProtection": False},
        }
        backup_handler = rds.DBAutomatedBackupHandler()
        session.rds.instances["db-one"] = _instance_record()
        session.rds.tags[identity["arn"]] = owner.copy()
        session.rds.automated_backups["dbi-123"] = _automated_backup_record(TagList=[])
        intent = backup_handler.record_for_instance("db-one", parent["creation_identity"], owner)
        verified = backup_handler.capture_identity(
            session, intent.resource_id, intent.identity, parent["creation_identity"])
        backup = {
            "key": "backup", "id": intent.resource_id, "name": intent.resource_id,
            "type": rds_executor.AUTOMATED_BACKUP, "status": "ACTIVE", "created": True,
            "managed_parent": "parent", "automated_backup": True, "dependencies": ["parent"],
            "creation_identity": verified, "ownership_tags": owner,
        }
        manifest = {"run_id": run_id, "account": ACCOUNT, "region": "us-east-1",
                    "resources": [parent, backup]}
        manifests.save(self.root, manifest)
        original_delete = session.rds.delete_db_instance

        def delete_instance(**params):
            saved = manifests.load(self.root, run_id)
            self.assertEqual("DELETE_PENDING", saved["resources"][0]["status"])
            self.assertEqual("DELETE_PENDING", saved["resources"][1]["status"])
            self.assertEqual("CREATING", saved["resources"][2]["status"])
            result = original_delete(**params)
            name = params["FinalDBSnapshotIdentifier"]
            arn = f"arn:aws:rds:us-east-1:{ACCOUNT}:snapshot:{name}"
            session.rds.snapshots[name] = {
                "DBSnapshotIdentifier": name, "DBSnapshotArn": arn,
                "DBInstanceIdentifier": "db-one", "DbiResourceId": "dbi-123",
                "SnapshotCreateTime": datetime(2026, 12, 1, tzinfo=timezone.utc),
                "Status": "available",
            }
            session.rds.tags[arn] = owner.copy()
            return result

        handlers = {"rds-db-instance": rds.DBInstanceHandler(),
                    "rds-db-snapshot": rds.DBSnapshotHandler(),
                    rds_executor.AUTOMATED_BACKUP: backup_handler}
        with patch.object(executor, "handler_for", side_effect=handlers.__getitem__), \
                patch.object(session.rds, "delete_db_instance", side_effect=delete_instance):
            final = rds_executor._final_snapshot(session, self.root, manifest, parent, backup)
        saved = manifests.load(self.root, run_id)
        self.assertEqual("ACTIVE", final["status"])
        self.assertEqual(final["id"], saved["resources"][2]["id"])
        self.assertTrue(saved["resources"][0]["delete_acknowledged"])
        self.assertFalse(backup_handler.exists(session, backup["id"]))

    def test_role_prerequisite_failure_happens_before_mutation(self):
        with patch("aws_cli.handlers.rds.verify_service_linked_role", side_effect=ValueError("role missing")):
            with self.assertRaisesRegex(ValueError, "role missing"):
                self.create()
        self.assertEqual([], self.events)
        self.assertEqual([], list(self.root.glob("*.json")))

    def test_orderability_and_kms_preflight_failure_precedes_children(self):
        instance = self.handlers["rds-db-instance"]
        for error in ("KMS key unavailable", "instance class not orderable", "invalid password"):
            with self.subTest(error=error), patch.object(instance, "preflight", side_effect=ValueError(error)):
                with self.assertRaisesRegex(ValueError, error):
                    self.create()
        self.assertEqual([], self.events)
        self.assertEqual([], list(self.root.glob("*.json")))

    def test_bad_rds_tags_fail_before_any_bundle_mutation(self):
        plan = rds_executor.plan_for("rds-db-instance")
        for tags in ({"rds:reserved": "x"}, {"key": "bad\nvalue"}, {"key": "x" * 257}):
            with self.subTest(tags=tags), self.assertRaises(ValueError):
                executor.create(self.session, self.root, [item.kind for item in plan], tags,
                                plan=plan, bundle=CONFIG.copy())
        self.assertEqual([], self.events)
        self.assertEqual([], list(self.root.glob("*.json")))

    def test_invalid_generated_owner_fails_before_network_mutation(self):
        with patch.object(rds_executor.getpass, "getuser", return_value="invalid\\user"):
            with self.assertRaisesRegex(ValueError, "tag value"):
                self.create()
        self.assertEqual([], self.events)
        self.assertEqual([], list(self.root.glob("*.json")))

    def test_backup_intent_waits_for_missing_instance_generation_id(self):
        handler = self.handlers["rds-db-instance"]
        create = handler.create_configured

        def partial(*args):
            receipt = create(*args)
            initial = json.loads(receipt.identity)
            initial["dbi_resource_id"] = None
            self.records[receipt.resource_id]["identity"] = json.dumps(initial)
            return CreatedResource(receipt.resource_id, json.dumps(initial))

        def hydrate(session, resource_id, identity):
            data = json.loads(identity)
            data["dbi_resource_id"] = f"dbi-{resource_id}"
            result = json.dumps(data)
            self.records[resource_id]["identity"] = result
            return result

        with patch.object(handler, "create_configured", side_effect=partial), \
                patch.object(handler, "capture_identity", side_effect=hydrate):
            run = self.create()
        manifest = manifests.load(self.root, run)
        backup = next(item for item in manifest["resources"] if item.get("automated_backup"))
        self.assertEqual("ACTIVE", backup["status"])
        self.assertTrue(backup["id"].startswith("dbi-"))

    def test_backup_creation_timeout_recovers_without_recreating_instance(self):
        backup_handler = self.handlers[rds_executor.AUTOMATED_BACKUP]
        with patch.object(backup_handler, "wait_until_available", side_effect=ValueError("backup pending")):
            with self.assertRaisesRegex(ValueError, "backup pending"):
                self.create()
        pending = manifests.inventory(self.root)[0]
        parent = next(item for item in pending["resources"] if item["type"] == "rds-db-instance")
        backup = next(item for item in pending["resources"] if item.get("automated_backup"))
        self.assertEqual("UNVERIFIED", parent["status"])
        self.assertEqual("UNVERIFIED", backup["status"])
        _, unresolved = executor.recover(self.session, self.root, pending["run_id"])
        self.assertFalse(unresolved)
        recovered = manifests.load(self.root, pending["run_id"])
        self.assertTrue(all(item["status"] == "ACTIVE" for item in recovered["resources"]))
        self.assertEqual(1, self.events.count(("create", "rds-db-instance")))

    def test_bad_tag_update_fails_before_any_group_member_changes(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        before = {key: dict(value["tags"]) for key, value in self.records.items()}
        with self.assertRaises(ValueError):
            executor.change(self.session, self.root, manifest, manifest["resources"],
                            "tag", {"rds:reserved": "x"})
        self.assertEqual(before, {key: value["tags"] for key, value in self.records.items()})

    def test_group_tag_limit_failure_precedes_every_mutation(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        subnet = next(item for item in manifest["resources"] if item["type"] == "subnet")
        existing = self.records[subnet["id"]]["tags"]
        while len(existing) < 50:
            existing[f"existing-{len(existing)}"] = "value"
        before = {key: dict(value["tags"]) for key, value in self.records.items()}
        with self.assertRaises(ValueError):
            executor.change(self.session, self.root, manifest, manifest["resources"],
                            "tag", {"extra": "value"})
        self.assertEqual(before, {key: value["tags"] for key, value in self.records.items()})

    def test_snapshot_requires_verified_tracked_source(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        source = next(item for item in manifest["resources"] if item["type"] == "rds-db-instance")
        config = {"source_run": run, "source_key": source["key"],
                  "accept_cost": True, "accept_name_race": True}
        snapshot_run = self.create("rds-db-snapshot", config)
        self.assertIn(("source", source["id"]), self.events)
        snapshot = manifests.load(self.root, snapshot_run)["resources"][0]
        self.assertEqual("ACTIVE", snapshot["status"])
        self.records[source["id"]]["tags"]["team"] = "other"
        with self.assertRaisesRegex(ValueError, "ownership"):
            self.create("rds-db-snapshot", config)

    def test_snapshot_source_requires_manifest_lock(self):
        run = self.create()
        source = next(item for item in manifests.load(self.root, run)["resources"]
                      if item["type"] == "rds-db-instance")
        config = {"source_run": run, "source_key": source["key"],
                  "accept_cost": True, "accept_name_race": True}
        plan = rds_executor.plan_for("rds-db-snapshot")
        with self.assertRaisesRegex(ValueError, "mutation lock"):
            executor.create(self.session, self.root, [item.kind for item in plan], {},
                            plan=plan, bundle=config)
        self.assertNotIn(("create", "rds-db-snapshot"), self.events)

    def test_final_snapshot_deleted_before_network(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        result = manifests.load(self.root, run)
        self.assertTrue(all(item["status"] == "DELETED" for item in result["resources"]))
        deletes = [kind for action, kind in self.events if action == "delete"]
        self.assertEqual(["rds-db-instance", "rds-db-snapshot", rds_executor.SUBNET_GROUP,
                          "security-group", "subnet", "subnet", "vpc"], deletes)
        parent = next(item for item in result["resources"] if item["type"] == "rds-db-instance")
        self.assertTrue(parent["delete_acknowledged"])
        self.assertEqual(parent["final_snapshot_identifier"],
                         parent["delete_receipt"]["FinalDBSnapshotIdentifier"])

    def test_unknown_instance_delete_never_adopts_or_retries_final(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        self.handlers["rds-db-instance"].fail_delete = True
        with self.assertRaises(TimeoutError):
            executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        pending = manifests.load(self.root, run)
        final = next(item for item in pending["resources"] if item.get("final_snapshot"))
        self.records[final["name"]] = {"tags": final["ownership_tags"], "identity": "untrusted"}
        self.handlers["rds-db-instance"].fail_delete = False
        with self.assertRaisesRegex(ValueError, "uncertain"):
            executor.change(self.session, self.root, pending, pending["resources"], "delete")
        self.assertEqual(1, self.events.count(("delete", "rds-db-instance")))
        self.assertNotIn(("delete", "rds-db-snapshot"), self.events)

    def test_deletion_protection_blocks_without_changing_state(self):
        config = CONFIG.copy()
        config["DeletionProtection"] = True
        run = self.create(config=config)
        manifest = manifests.load(self.root, run)
        with self.assertRaisesRegex(ValueError, "never be disabled"):
            executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        self.assertNotIn(("delete", "rds-db-instance"), self.events)
        self.assertEqual("ACTIVE", next(item for item in manifests.load(self.root, run)["resources"]
                                        if item["type"] == "rds-db-instance")["status"])

    def test_create_timeout_is_unknown_and_recovery_cancels_only_unstarted(self):
        self.handlers["rds-db-subnet-group"].fail_create = True
        with self.assertRaises(TimeoutError):
            self.create()
        manifest = manifests.inventory(self.root)[0]
        _, unresolved = executor.recover(self.session, self.root, manifest["run_id"])
        self.assertTrue(unresolved)
        records = manifests.load(self.root, manifest["run_id"])["resources"]
        self.assertEqual("CREATING", next(item for item in records if item["type"] == rds_executor.SUBNET_GROUP)["status"])
        self.assertEqual("CANCELLED", next(item for item in records if item["type"] == "rds-db-instance")["status"])
        self.assertEqual("CANCELLED", next(item for item in records if item.get("automated_backup"))["status"])
        with self.assertRaisesRegex(ValueError, "pending"):
            executor.change(self.session, self.root, manifests.load(self.root, manifest["run_id"]), records, "delete")

    def test_tag_readback_and_untracked_selection(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        with patch("builtins.print") as output:
            executor.change(self.session, self.root, manifest, manifest["resources"], "tag", {"project": "demo"})
        output.assert_any_call("Generated RDS automated-backup tags are not updated or verified by this operation.")
        backup = next(item for item in manifest["resources"] if item.get("automated_backup"))
        self.assertNotIn("project", self.records[backup["id"]]["tags"])
        self.assertTrue(all(self.records[item["id"]]["tags"]["project"] == "demo"
                            for item in manifest["resources"] if not item.get("automated_backup")))
        source = next(item for item in manifest["resources"] if item["type"] == "rds-db-instance")
        snapshot_run = self.create("rds-db-snapshot", {"source_run": run, "source_key": source["key"],
                                   "accept_cost": True, "accept_name_race": True})
        snapshot = manifests.load(self.root, snapshot_run)
        executor.change(self.session, self.root, snapshot, snapshot["resources"], "tag", {"project": "demo"})
        self.assertEqual("demo", self.records[snapshot["resources"][0]["id"]]["tags"]["project"])
        with self.assertRaisesRegex(ValueError, "uniquely tracked"):
            executor.change(self.session, self.root, manifest, [{"key": "unknown"}], "delete")

    def test_final_snapshot_timeout_resumes_only_after_acknowledgement(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        snapshot = self.handlers["rds-db-snapshot"]
        with patch.object(snapshot, "state", return_value="creating"), \
                patch.object(executor, "monotonic", side_effect=[0, 301]):
            with self.assertRaisesRegex(ValueError, "bounded wait"):
                executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        pending = manifests.load(self.root, run)
        parent = next(item for item in pending["resources"] if item["type"] == "rds-db-instance")
        self.assertTrue(parent["delete_acknowledged"])
        self.assertEqual("CREATING", next(item for item in pending["resources"]
                                          if item.get("final_snapshot"))["status"])
        executor.change(self.session, self.root, pending, pending["resources"], "delete")
        self.assertEqual(1, self.events.count(("delete", "rds-db-instance")))
        self.assertTrue(all(item["status"] == "DELETED"
                            for item in manifests.load(self.root, run)["resources"]))

    def test_backup_absence_timeout_blocks_network_and_resume_is_safe(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        instance = self.handlers["rds-db-instance"]
        instance.backup_stays = True
        wait_absent = rds_executor._wait_absent

        def wait(session, manifest, item):
            if item.get("automated_backup"):
                with patch.object(executor, "monotonic", side_effect=[0, 301]):
                    return wait_absent(session, manifest, item)
            return wait_absent(session, manifest, item)

        with patch.object(rds_executor, "_wait_absent", side_effect=wait):
            with self.assertRaisesRegex(ValueError, "bounded wait"):
                executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        pending = manifests.load(self.root, run)
        backup = next(item for item in pending["resources"] if item.get("automated_backup"))
        self.assertEqual("DELETE_PENDING", backup["status"])
        self.assertNotIn(("delete", "vpc"), self.events)
        del self.records[backup["id"]]
        executor.change(self.session, self.root, pending, pending["resources"], "delete")
        self.assertEqual(1, self.events.count(("delete", "rds-db-instance")))
        self.assertTrue(all(item["status"] == "DELETED"
                            for item in manifests.load(self.root, run)["resources"]))

    def test_backup_access_error_preserves_pending_parent(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        backup_handler = self.handlers[rds_executor.AUTOMATED_BACKUP]
        exists = backup_handler.exists

        def deny_after_instance_delete(session, resource_id):
            if ("delete", "rds-db-instance") in self.events:
                raise PermissionError("backup describe denied")
            return exists(session, resource_id)

        with patch.object(backup_handler, "exists", side_effect=deny_after_instance_delete):
            with self.assertRaisesRegex(PermissionError, "denied"):
                executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        result = manifests.load(self.root, run)
        self.assertEqual("BUNDLE_CLEANUP_PENDING",
                         next(item["status"] for item in result["resources"]
                              if item["type"] == "rds-db-instance"))
        self.assertNotIn(("delete", "vpc"), self.events)

    def test_backup_not_found_response_resumes_acknowledged_cleanup(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        backup_handler = self.handlers[rds_executor.AUTOMATED_BACKUP]
        original_exists = backup_handler.exists
        aws_session = FakeSession()
        real_backup = rds.DBAutomatedBackupHandler()

        def exists(session, resource_id):
            if ("delete", "rds-db-instance") not in self.events:
                return original_exists(session, resource_id)
            return real_backup.exists(aws_session, resource_id)

        operation = "DescribeDBInstanceAutomatedBackups"
        with patch.object(backup_handler, "exists", side_effect=exists):
            with patch.object(aws_session.rds, "describe_db_instance_automated_backups",
                              side_effect=_client_error("AccessDenied", operation)):
                with self.assertRaisesRegex(ClientError, "AccessDenied"):
                    executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
            pending = manifests.load(self.root, run)
            self.assertEqual("BUNDLE_CLEANUP_PENDING",
                             next(item["status"] for item in pending["resources"]
                                  if item["type"] == "rds-db-instance"))
            self.assertNotIn(("delete", "vpc"), self.events)
            with patch.object(aws_session.rds, "describe_db_instance_automated_backups",
                              side_effect=_client_error("DBInstanceAutomatedBackupNotFound", operation)):
                executor.change(self.session, self.root, pending, pending["resources"], "delete")
        self.assertEqual(1, self.events.count(("delete", "rds-db-instance")))
        self.assertTrue(all(item["status"] == "DELETED"
                            for item in manifests.load(self.root, run)["resources"]))

    def test_backup_identity_mismatch_blocks_instance_deletion(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        backup = next(item for item in manifest["resources"] if item.get("automated_backup"))
        evidence = json.loads(backup["creation_identity"])
        evidence["source_instance_arn"] = "arn:replacement"
        backup["creation_identity"] = json.dumps(evidence)
        manifests.save(self.root, manifest)
        with self.assertRaisesRegex(ValueError, "source identity"):
            executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        self.assertNotIn(("delete", "rds-db-instance"), self.events)

    def test_snapshot_timeout_retains_receipt_and_recovery_captures_identity(self):
        run = self.create()
        source = next(item for item in manifests.load(self.root, run)["resources"]
                      if item["type"] == "rds-db-instance")
        config = {"source_run": run, "source_key": source["key"],
                  "accept_cost": True, "accept_name_race": True}
        snapshot_handler = self.handlers["rds-db-snapshot"]
        with patch.object(snapshot_handler, "wait_until_available", side_effect=ValueError("timeout")):
            with self.assertRaisesRegex(ValueError, "timeout"):
                self.create("rds-db-snapshot", config)
        pending = next(item for item in manifests.inventory(self.root) if item["run_id"] != run)
        record = pending["resources"][0]
        self.assertEqual("UNVERIFIED", record["status"])
        self.assertTrue(record["id"])
        _, unresolved = executor.recover(self.session, self.root, pending["run_id"])
        self.assertFalse(unresolved)
        self.assertEqual("ACTIVE", manifests.load(self.root, pending["run_id"])["resources"][0]["status"])


class RDSHandlerReceiptTests(unittest.TestCase):
    def test_snapshot_response_without_timestamp_is_returned_before_describe(self):
        client = Mock()
        client.create_db_snapshot.return_value = {"DBSnapshot": {
            "DBSnapshotIdentifier": "snapshot-one", "DBInstanceIdentifier": "instance-one",
            "DbiResourceId": "dbi-one", "Status": "creating",
        }}
        with patch.object(rds, "_verify_source", return_value=({}, {"dbi_resource_id": "dbi-one"})), \
                patch.object(rds, "verify_service_linked_role"), patch.object(rds, "_client", return_value=client):
            receipt = rds.DBSnapshotHandler().create_from_tracked_instance(
                Session(), "snapshot-one", OWNER, "instance-one", "source-identity")
        self.assertEqual("snapshot-one", receipt.resource_id)
        self.assertIn('"snapshot_create_time":null', receipt.identity)
        client.describe_db_snapshots.assert_not_called()
        snapshot = {"DBSnapshotIdentifier": "snapshot-one", "DBInstanceIdentifier": "instance-one",
                    "DbiResourceId": "dbi-one", "Status": "available",
                    "DBSnapshotArn": "arn:snapshot",
                    "SnapshotCreateTime": datetime(2026, 1, 1, tzinfo=timezone.utc)}
        with patch.object(rds, "_snapshot_record", return_value=snapshot):
            identity = rds.DBSnapshotHandler().capture_identity(Session(), receipt.resource_id, receipt.identity)
        self.assertIn("2026-01-01", identity)

    def test_service_role_must_match_expected_identity_and_trust(self):
        session = Mock()
        role = {"RoleName": "AWSServiceRoleForRDS", "Path": "/aws-service-role/rds.amazonaws.com/",
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/rds.amazonaws.com/AWSServiceRoleForRDS",
                "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow",
                    "Principal": {"Service": "rds.amazonaws.com"}, "Action": "sts:AssumeRole"}]}}
        session.client.return_value.get_role.return_value = {"Role": role}
        self.assertEqual(role["Arn"], rds.verify_service_linked_role(session))
        role["AssumeRolePolicyDocument"] = {"Statement": []}
        with self.assertRaises(ValueError):
            rds.verify_service_linked_role(session)


if __name__ == "__main__":
    unittest.main()
