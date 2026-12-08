"""Offline lifecycle tests using a disposable in-memory handler."""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import EndpointConnectionError

from aws_cli import executor, manifests, registry
from aws_cli.cli import main
from aws_cli.auth import AuthenticationError
from aws_cli.models import CreatedResource, Dependency


class FakeHandler:
    def __init__(self):
        self.resources = {}
        self.calls = []

    def create(self, session, resource_id, tags, dependencies):
        self.calls.append(("create", resource_id))
        if resource_id in self.resources:
            raise ValueError("Already exists")
        self.resources[resource_id] = dict(tags)
        return CreatedResource(resource_id, f"identity:{resource_id}")

    def matches_identity(self, session, resource_id, identity):
        return identity == f"identity:{resource_id}"

    def read_tags(self, session, resource_id):
        return dict(self.resources[resource_id])

    def update_tags(self, session, resource_id, changes):
        self.calls.append(("tag", resource_id))
        for key, value in changes.items():
            if value is None:
                self.resources[resource_id].pop(key, None)
            else:
                self.resources[resource_id][key] = value

    def delete(self, session, resource_id):
        self.calls.append(("delete", resource_id))
        del self.resources[resource_id]

    def exists(self, session, resource_id):
        return resource_id in self.resources


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.old_dir = Path.cwd()
        os.chdir(self.temp.name)
        self.addCleanup(os.chdir, self.old_dir)
        self.handler = FakeHandler()
        self.registry = patch.dict(registry.HANDLERS, {"s3": self.handler}, clear=True)
        self.registry.start()
        self.addCleanup(self.registry.stop)
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value.get_caller_identity.return_value = {
            "Account": "325880643273", "Arn": "test-arn"
        }
        self.session_patch = patch("aws_cli.cli.create_session", return_value=self.session)
        self.session_patch.start()
        self.addCleanup(self.session_patch.stop)

    def call(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = main(args)
        return result, out.getvalue(), err.getvalue()

    def create_run(self, count=1):
        result, _, error = self.call(["create", "--types", "s3", "--quantity", str(count), "--yes"])
        self.assertEqual(result, 0, error)
        return manifests.inventory(Path("manifests"))[0]

    def test_create_tag_delete_and_tombstone(self):
        run = self.create_run()
        run_id = run["run_id"]
        resource_id = run["resources"][0]["id"]
        code, _, error = self.call(["tag", "--run", run_id, "--set", "purpose=test", "--yes"])
        self.assertEqual(code, 0, error)
        self.assertEqual(self.handler.resources[resource_id]["purpose"], "test")
        code, _, error = self.call(["delete", "--run", run_id, "--yes"])
        self.assertEqual(code, 0, error)
        self.assertNotIn(resource_id, self.handler.resources)
        self.assertEqual(manifests.load(Path("manifests"), run_id)["resources"][0]["status"], "DELETED")

    def test_wrong_account_and_dry_run_never_mutate(self):
        self.session.client.return_value.get_caller_identity.return_value["Account"] = "000000000000"
        self.assertEqual(self.call(["create", "--types", "s3", "--yes"])[0], 1)
        self.assertEqual(self.handler.calls, [])
        self.session.client.return_value.get_caller_identity.return_value["Account"] = "325880643273"
        self.assertEqual(self.call(["create", "--types", "s3", "--dry-run"])[0], 0)
        self.assertEqual(self.handler.calls, [])
        self.assertEqual(list(Path("manifests").glob("*.json")), [])

    def test_missing_manifest_and_untracked_resource_fail(self):
        self.assertEqual(self.call(["delete", "--run", "00000000-0000-0000-0000-000000000000", "--yes"])[0], 1)
        self.handler.resources["unrelated"] = {"team": "omnitrix"}
        run = self.create_run()
        self.assertEqual(self.call(["tag", "--arn", "unrelated", "--set", "x=y", "--yes"])[0], 1)
        self.assertIn("unrelated", self.handler.resources)
        (Path("manifests") / (run["run_id"] + ".json")).unlink()
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)

    def test_blocked_types_cannot_be_mutated_from_a_manifest(self):
        run = self.create_run()
        original_calls = list(self.handler.calls)
        for kind in ("ssm", "iam-policy"):
            run["resources"][0]["type"] = kind
            manifests.save(Path("manifests"), run)
            for operation in ("tag", "delete"):
                with self.subTest(kind=kind, operation=operation):
                    self.session.client.reset_mock()
                    args = [operation, "--run", run["run_id"], "--yes"]
                    if operation == "tag":
                        args.extend(["--set", "purpose=test"])
                    code, _, error = self.call(args)
                    self.assertEqual(code, 1)
                    self.assertIn("blocked", error)
                    self.assertTrue(self.session.client.call_args_list)
                    self.assertTrue(all(call.args[0] == "sts" for call in self.session.client.call_args_list))
                    self.assertEqual(self.handler.calls, original_calls)
                    saved = manifests.load(Path("manifests"), run["run_id"])
                    self.assertEqual(saved["resources"][0]["status"], "ACTIVE")

    def test_protected_tags_and_changed_ownership_refused(self):
        run = self.create_run()
        resource = run["resources"][0]["id"]
        self.assertEqual(self.call(["tag", "--run", run["run_id"], "--set", "team=other", "--yes"])[0], 1)
        self.handler.resources[resource]["run-id"] = "different"
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        self.assertIn(resource, self.handler.resources)

    def test_interruption_preserves_unverified_creation(self):
        def interrupt(session, resource_id, tags, dependencies):
            self.handler.resources[resource_id] = tags
            raise KeyboardInterrupt
        self.handler.create = interrupt
        self.assertEqual(self.call(["create", "--types", "s3", "--yes"])[0], 130)
        run = manifests.inventory(Path("manifests"))[0]
        self.assertEqual(run["resources"][0]["status"], "CREATING")
        self.assertFalse(run["resources"][0]["created"])
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)

    def test_dependency_order(self):
        run = self.create_run(2)
        first, second = run["resources"]
        second["dependencies"] = [first["key"]]
        manifests.save(Path("manifests"), run)
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 0)
        self.assertEqual([item[1] for item in self.handler.calls if item[0] == "delete"],
                         [second["id"], first["id"]])

    def test_pending_delete_stops_before_dependency(self):
        run = self.create_run(2)
        first, second = run["resources"]
        second["dependencies"] = [first["key"]]
        manifests.save(Path("manifests"), run)
        self.handler.delete = Mock()
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        self.handler.delete.assert_called_once_with(self.session, second["id"])
        saved = manifests.load(Path("manifests"), run["run_id"])
        self.assertEqual(saved["resources"][1]["status"], "DELETE_PENDING")
        self.assertEqual(saved["resources"][0]["status"], "ACTIVE")

    def test_tag_readback_failure_records_pending(self):
        run = self.create_run()
        self.handler.update_tags = Mock()
        self.assertEqual(self.call(["tag", "--run", run["run_id"], "--set", "x=y", "--yes"])[0], 1)
        saved = manifests.load(Path("manifests"), run["run_id"])
        self.assertEqual(saved["resources"][0]["status"], "TAG_PENDING")

    def test_dry_run_tag_and_delete_do_not_mutate(self):
        run = self.create_run()
        original_calls = list(self.handler.calls)
        for args in (["tag", "--run", run["run_id"], "--set", "x=y", "--dry-run"],
                     ["delete", "--run", run["run_id"], "--dry-run"]):
            self.assertEqual(self.call(args)[0], 0)
        self.assertEqual(self.handler.calls, original_calls)
        self.assertEqual(manifests.load(Path("manifests"), run["run_id"])["resources"][0]["status"], "ACTIVE")

    def test_interactive_cancel_and_selection_are_tracked_only(self):
        run = self.create_run(2)
        self.handler.resources["unrelated"] = {"name": "unrelated"}
        with patch("builtins.input", return_value="0"):
            result, output, _ = self.call(["delete"])
        self.assertEqual(result, 0)
        self.assertNotIn("unrelated", output)
        self.assertEqual(len([r for r in run["resources"] if r["id"] in output]), 2)
        self.assertEqual(len(self.handler.resources), 3)

    def test_wrong_account_blocks_existing_resource_mutation(self):
        run = self.create_run()
        self.session.client.return_value.get_caller_identity.return_value["Account"] = "000000000000"
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        self.assertEqual([call for call in self.handler.calls if call[0] == "delete"], [])

    def test_interactive_create_and_status_refresh(self):
        with patch("builtins.input", side_effect=["1", "2", "", "y"]):
            code, _, error = self.call(["create"])
        self.assertEqual(code, 0, error)
        run = manifests.inventory(Path("manifests"))[0]
        self.assertEqual(len(run["resources"]), 2)
        code, output, error = self.call(["status", "--run", run["run_id"], "--refresh"])
        self.assertEqual(code, 0, error)
        self.assertEqual(output.count("AWS_PRESENT"), 2)

    def test_create_interactive_cancel_prevents_session(self):
        with patch("builtins.input", return_value="0"):
            code, _, error = self.call(["create"])
        self.assertEqual(code, 0, error)
        self.assertEqual(self.handler.calls, [])
        self.assertFalse(Path("manifests").exists())

    def test_missing_credentials_do_not_create(self):
        with patch("aws_cli.cli.create_session", side_effect=AuthenticationError("Missing credentials")):
            self.assertEqual(self.call(["create", "--types", "s3", "--yes"])[0], 1)
        self.assertEqual(self.handler.calls, [])
        self.assertFalse(Path("manifests").exists())

    def test_missing_tracked_aws_resource_fails_closed(self):
        run = self.create_run()
        del self.handler.resources[run["resources"][0]["id"]]
        code, _, error = self.call(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("not found", error)

    def test_generated_id_and_explicit_create_dependencies(self):
        events = []
        parent = self.handler
        child = FakeHandler()
        def create_generated(session, name, tags, dependencies):
            events.append(("parent", dict(dependencies)))
            parent.resources["aws-generated-id"] = dict(tags)
            return CreatedResource("aws-generated-id", "generation-1")
        parent.create = create_generated
        parent.matches_identity = lambda session, resource_id, identity: (
            resource_id == "aws-generated-id" and identity == "generation-1"
        )
        original = child.create
        def create_child(session, name, tags, dependencies):
            events.append(("child", dict(dependencies)))
            return original(session, name, tags, dependencies)
        child.create = create_child
        with patch.dict(registry.HANDLERS, {"sqs": child}):
            code, _, error = self.call([
                "create", "--types", "sqs,s3", "--depends-on", "sqs=s3", "--yes"
            ])
        self.assertEqual(code, 0, error)
        run = manifests.inventory(Path("manifests"))[0]
        first, second = run["resources"]
        self.assertEqual((first["type"], first["id"], second["type"]), ("s3", "aws-generated-id", "sqs"))
        self.assertEqual(second["dependencies"], [first["key"]])
        self.assertEqual(events, [
            ("parent", {}), ("child", {first["key"]: Dependency("s3", "aws-generated-id")})
        ])

    def test_creation_receipt_persisted_before_verification_and_recovered(self):
        self.handler.matches_identity = Mock(side_effect=KeyboardInterrupt)
        self.assertEqual(self.call(["create", "--types", "s3", "--yes"])[0], 130)
        run = manifests.inventory(Path("manifests"))[0]
        item = run["resources"][0]
        self.assertEqual(item["status"], "UNVERIFIED")
        self.assertIn(item["id"], self.handler.resources)
        self.assertTrue(item["creation_identity"])
        self.handler.matches_identity = Mock(return_value=True)
        code, _, error = self.call(["status", "--run", run["run_id"], "--recover"])
        self.assertEqual(code, 0, error)
        self.assertEqual(manifests.load(Path("manifests"), run["run_id"])["resources"][0]["status"], "ACTIVE")

    def test_returned_id_without_identity_is_saved_but_not_adopted(self):
        self.handler.create = Mock(return_value=CreatedResource("aws-generated-id", ""))
        self.assertEqual(self.call(["create", "--types", "s3", "--yes"])[0], 1)
        run = manifests.inventory(Path("manifests"))[0]
        item = run["resources"][0]
        self.assertEqual(item["id"], "aws-generated-id")
        self.assertEqual(item["status"], "UNVERIFIED")
        self.assertFalse(item["created"])
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 1)
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)

    def test_ambiguous_creation_is_never_retried_or_adopted(self):
        def timeout(session, name, tags, dependencies):
            self.handler.calls.append(("create", name))
            self.handler.resources["unknown-generated-id"] = dict(tags)
            raise EndpointConnectionError(endpoint_url="https://example.invalid")
        self.handler.create = timeout
        code, _, _ = self.call(["create", "--types", "s3", "--yes"])
        self.assertEqual(code, 1)
        run = manifests.inventory(Path("manifests"))[0]
        self.assertIsNone(run["resources"][0]["id"])
        self.assertEqual(run["resources"][0]["status"], "CREATING")
        self.handler.exists = Mock(side_effect=AssertionError("Must not search for uncertain resources"))
        code, output, _ = self.call(["status", "--run", run["run_id"], "--recover"])
        self.assertEqual(code, 1)
        self.assertIn("uncertain creation", output)
        self.assertEqual(len(self.handler.calls), 1)
        self.handler.exists.assert_not_called()

    def test_failed_prerequisite_stops_child_and_cancels_unstarted(self):
        child = FakeHandler()
        self.handler.create = Mock(side_effect=EndpointConnectionError(endpoint_url="https://example.invalid"))
        with patch.dict(registry.HANDLERS, {"sqs": child}):
            code, _, _ = self.call([
                "create", "--types", "sqs,s3", "--depends-on", "sqs=s3", "--yes"
            ])
            self.assertEqual(code, 1)
            run = manifests.inventory(Path("manifests"))[0]
            self.assertEqual([r["status"] for r in run["resources"]], ["CREATING", "PLANNED"])
            code, _, _ = self.call(["status", "--run", run["run_id"], "--recover"])
        self.assertEqual(code, 1)
        run = manifests.load(Path("manifests"), run["run_id"])
        self.assertEqual([r["status"] for r in run["resources"]], ["CREATING", "CANCELLED"])
        self.assertEqual(child.calls, [])

    def test_prerequisite_rechecked_before_child_creation(self):
        child = FakeHandler()
        self.handler.matches_identity = Mock(side_effect=[True, False])
        with patch.dict(registry.HANDLERS, {"sqs": child}):
            code, _, _ = self.call([
                "create", "--types", "s3,sqs", "--depends-on", "sqs=s3", "--yes"
            ])
        self.assertEqual(code, 1)
        run = manifests.inventory(Path("manifests"))[0]
        self.assertEqual([r["status"] for r in run["resources"]], ["ACTIVE", "PLANNED"])
        self.assertEqual(child.calls, [])

    def test_unknown_dependent_blocks_prerequisite_deletion(self):
        child = FakeHandler()
        child.create = Mock(side_effect=EndpointConnectionError(endpoint_url="https://example.invalid"))
        with patch.dict(registry.HANDLERS, {"sqs": child}):
            self.assertEqual(self.call([
                "create", "--types", "s3,sqs", "--depends-on", "sqs=s3", "--yes"
            ])[0], 1)
            run = manifests.inventory(Path("manifests"))[0]
            self.assertEqual([r["status"] for r in run["resources"]], ["ACTIVE", "CREATING"])
            self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        self.assertIn(run["resources"][0]["id"], self.handler.resources)

    def test_dependency_cycle_and_ambiguous_quantities_fail_before_aws(self):
        with patch.dict(registry.HANDLERS, {"sqs": FakeHandler()}):
            for args in (
                ["create", "--types", "s3,sqs", "--depends-on", "s3=sqs",
                 "--depends-on", "sqs=s3", "--yes"],
                ["create", "--types", "s3,sqs", "--quantity", "2",
                 "--depends-on", "sqs=s3", "--yes"],
            ):
                self.assertEqual(self.call(args)[0], 1)
        self.assertEqual(self.handler.calls, [])
        self.assertFalse(Path("manifests").exists())

    def test_recovery_rejects_replaced_identity_and_wrong_account(self):
        run = self.create_run()
        run["resources"][0]["status"] = "UNVERIFIED"
        manifests.save(Path("manifests"), run)
        self.handler.matches_identity = Mock(return_value=False)
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 1)
        self.session.client.return_value.get_caller_identity.return_value["Account"] = "000000000000"
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 1)
        self.assertEqual(manifests.load(Path("manifests"), run["run_id"])["resources"][0]["status"], "UNVERIFIED")

    def test_tag_and_delete_recovery_require_evidence(self):
        run = self.create_run()
        item = run["resources"][0]
        self.handler.update_tags = Mock()
        self.assertEqual(self.call(["tag", "--run", run["run_id"], "--set", "x=y", "--yes"])[0], 1)
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 1)
        self.handler.resources[item["id"]]["x"] = "y"
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 0)
        def interrupt_after_delete(session, resource_id):
            del self.handler.resources[resource_id]
            raise KeyboardInterrupt
        self.handler.delete = interrupt_after_delete
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 130)
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 1)
        self.assertEqual(manifests.load(Path("manifests"), run["run_id"])["resources"][0]["status"],
                         "DELETE_PENDING")

    def test_recovery_does_not_retry_pending_deletion(self):
        run = self.create_run()
        self.handler.delete = Mock()
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        code, output, _ = self.call(["status", "--run", run["run_id"], "--recover"])
        self.assertEqual(code, 1)
        self.assertIn("still pending", output)
        self.handler.delete.assert_called_once()
        self.assertEqual(manifests.load(Path("manifests"), run["run_id"])["resources"][0]["status"],
                         "DELETE_PENDING")

    def test_legacy_or_forged_records_without_creation_identity_fail_closed(self):
        run = self.create_run()
        del run["resources"][0]["creation_identity"]
        manifests.save(Path("manifests"), run)
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        run["resources"][0]["status"] = "UNVERIFIED"
        manifests.save(Path("manifests"), run)
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 1)

    def test_atomic_save_retries_transient_windows_replace_error(self):
        run = self.create_run()
        replace = os.replace
        denied = PermissionError("temporarily locked")
        denied.winerror = 5
        def transient_replace(source, target):
            if mocked.call_count == 1:
                raise denied
            replace(source, target)
        with patch("aws_cli.manifests.os.replace", side_effect=transient_replace) as mocked, \
                patch("aws_cli.manifests.time.sleep"):
            run["resources"][0]["status"] = "UNVERIFIED"
            manifests.save(Path("manifests"), run)
        self.assertEqual(mocked.call_count, 2)
        self.assertEqual(manifests.load(Path("manifests"), run["run_id"])["resources"][0]["status"], "UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
