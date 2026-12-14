"""Offline ECS lifecycle, dependency and failure-recovery tests."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import EndpointConnectionError

from aws_cli import ecs_executor, executor, manifests, registry
from aws_cli.cli import main
from aws_cli.models import CreatedResource

IMAGE = "325880643273.dkr.ecr.us-east-1.amazonaws.com/validation@sha256:" + "a" * 64
EXECUTION_ROLE = "arn:aws:iam::325880643273:role/aws-resource-ecs-execution"
TASK_ROLE = "arn:aws:iam::325880643273:role/aws-resource-ecs-task"


class FakeHandler:
    def __init__(self, kind, events):
        self.kind, self.events = kind, events
        self.resources = {}
        self.before_create = None
        self.pending = False
        self.readback_wrong = False
        self.changed_identity = False
        self.preflight_error = None

    def validate_config(self, config):
        if any(not isinstance(config.get(key), str) or not config[key] for key in ecs_executor.TASK_KEYS):
            raise ValueError("Approved image and roles required.")

    def verify_prerequisites(self, *args):
        if self.preflight_error:
            raise ValueError(self.preflight_error)

    def create(self, session, name, tags, dependencies):
        if self.before_create:
            self.before_create()
        rid = f"{self.kind}-{len(self.resources) + 1}"
        self.resources[rid] = dict(tags)
        return CreatedResource(rid, rid)

    def create_configured(self, session, name, tags, dependencies, config):
        return self.create(session, name, tags, dependencies)

    def create_in_zone(self, session, name, tags, dependencies, zone, cidr):
        return self.create(session, name, tags, dependencies)

    def verify_zone(self, *args):
        pass

    def exists(self, session, rid):
        return rid in self.resources

    def matches_identity(self, session, rid, identity):
        return rid == identity and not self.changed_identity

    matches_deletion_identity = matches_identity

    def read_tags(self, session, rid):
        result = dict(self.resources[rid])
        if self.readback_wrong:
            result.pop("purpose", None)
        return result

    def update_tags(self, session, rid, changes):
        for key, value in changes.items():
            if value is None:
                self.resources[rid].pop(key, None)
            else:
                self.resources[rid][key] = value

    def delete(self, session, rid):
        self.events.append(self.kind)
        if not self.pending:
            del self.resources[rid]

    def deregister(self, session, rid):
        self.events.append("deregister")

    def request_deletion(self, session, rid):
        self.delete(session, rid)

    def deletion_observation(self, session, rid, *args, **kwargs):
        if self.kind == "ecs-service" and kwargs.get("checkpoint"):
            kwargs["checkpoint"](kwargs.get("observed_dependencies") or {"tasks": [], "network_interfaces": []})
        return not self.exists(session, rid)


class ECSLifecycleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.events = []
        self.clock = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.session = Mock(region_name="us-east-1")
        self.handlers = {kind: FakeHandler(kind, self.events)
                         for kind in (*ecs_executor.KINDS, "vpc", "subnet", "security-group")}
        self.config = {"accept_best_effort": True, "accept_best_effort_cleanup": True,
                       "image": IMAGE, "execution_role_arn": EXECUTION_ROLE, "task_role_arn": TASK_ROLE}
        patches = [
            patch.dict(registry.HANDLERS, {**registry.HANDLERS, **self.handlers}),
            patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}),
            patch("aws_cli.executor.now", side_effect=lambda: self.clock.isoformat()),
            patch("aws_cli.executor.monotonic", side_effect=lambda: self.clock.timestamp()),
            patch("aws_cli.executor.sleep", side_effect=self.advance),
            patch.object(executor.ApplicationLoadBalancerHandler, "availability_zones",
                         return_value=["us-east-1a", "us-east-1b"]),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def advance(self, seconds):
        self.clock += timedelta(seconds=seconds)

    def create_run(self, kind="ecs-service"):
        plan = ecs_executor.plan_for(kind)
        config = self.config if kind != "ecs-cluster" else {key: True for key in ecs_executor.RISK_KEYS}
        with redirect_stdout(io.StringIO()):
            run_id = executor.create(self.session, self.root, [item.kind for item in plan], {},
                                     plan=plan, bundle=config)
        return manifests.load(self.root, run_id)

    def invoke(self, args):
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
            code = main(args)
        return code, output.getvalue(), errors.getvalue()

    def test_all_three_standalone_or_bundle_lifecycles(self):
        for kind in ecs_executor.KINDS:
            with self.subTest(kind=kind):
                run = self.create_run(kind)
                code, _, errors = self.invoke(["tag", "--run", run["run_id"], "--set", "purpose=test", "--yes"])
                self.assertEqual(code, 0, errors)
                for record in run["resources"]:
                    self.assertEqual(self.handlers[record["type"]].resources[record["id"]]["purpose"], "test")
                code, _, errors = self.invoke(["delete", "--run", run["run_id"], "--yes"])
                self.assertEqual(code, 0, errors)
                saved = manifests.load(self.root, run["run_id"])
                self.assertTrue(all(item["status"] == "DELETION_ASSUMED" for item in saved["resources"]))
                self.assertFalse(any(handler.resources for handler in self.handlers.values()))

    def test_service_children_and_reverse_cleanup_are_recorded(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "ecs-service")
        self.assertLessEqual(len(parent["name"]), 36)
        children = [item for item in run["resources"] if item is not parent]
        self.assertEqual(set(parent["dependencies"]), {item["key"] for item in children})
        self.assertTrue(all(item["managed_parent"] == parent["key"] for item in children))
        subnets = [item for item in children if item["type"] == "subnet"]
        self.assertEqual({item["cidr_block"] for item in subnets}, {"10.0.1.0/24", "10.0.2.0/24"})
        code, _, errors = self.invoke(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 0, errors)
        self.assertEqual(self.events, ["ecs-service", "deregister", "ecs-task-definition", "ecs-cluster",
                                      "security-group", "subnet", "subnet", "vpc"])
        parent = next(item for item in manifests.load(self.root, run["run_id"])["resources"]
                      if item["type"] == "ecs-service")
        self.assertEqual(parent["observed_dependencies"], {"tasks": [], "network_interfaces": []})

    def test_returned_ids_are_saved_before_followup_and_next_child(self):
        def check():
            saved = manifests.inventory(self.root)[0]
            definitions = [item for item in saved["resources"] if item["type"] == "ecs-task-definition"]
            self.assertEqual(definitions[0]["status"], "ACTIVE")
            self.assertTrue(definitions[0]["created"])
            self.assertTrue(definitions[0]["creation_identity"])
            self.assertEqual(next(item for item in saved["resources"] if item["type"] == "ecs-service")["status"],
                             "CREATING")
        self.handlers["ecs-service"].before_create = check
        self.create_run()

    def test_prerequisite_failure_creates_no_resources_or_manifest(self):
        self.handlers["ecs-task-definition"].preflight_error = "Execution role is overprivileged."
        with self.assertRaisesRegex(ValueError, "overprivileged"):
            self.create_run()
        self.assertEqual(manifests.inventory(self.root), [])
        self.assertFalse(any(handler.resources for handler in self.handlers.values()))

    def test_risk_approval_is_required_even_for_direct_executor(self):
        plan = ecs_executor.plan_for("ecs-service")
        for risk in ecs_executor.RISK_KEYS:
            with self.subTest(risk=risk), self.assertRaisesRegex(ValueError, "separate"):
                executor.create(self.session, self.root, [item.kind for item in plan], {},
                                plan=plan, bundle={**self.config, risk: False})
        self.assertFalse(any(handler.resources for handler in self.handlers.values()))

    def test_cluster_only_cli_creates_no_task_or_network(self):
        code, _, errors = self.invoke(["create", "--types", "ecs-cluster", "--accept-ecs-risks",
                                      "--accept-ecs-cleanup-risks", "--yes"])
        self.assertEqual(code, 0, errors)
        self.assertEqual([item["type"] for item in manifests.inventory(self.root)[0]["resources"]], ["ecs-cluster"])
        self.session.client.assert_not_called()

    def test_positive_count_is_blocked_before_credentials(self):
        code, _, errors = self.invoke(["create", "--types", "ecs-service", "--desired-count", "1", "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("Starting ECS tasks is blocked", errors)
        self.assertEqual(manifests.inventory(self.root), [])

    def test_yes_does_not_bypass_risk_confirmation(self):
        with patch("builtins.input", return_value="n"):
            code, output, _ = self.invoke(["create", "--types", "ecs-cluster", "--yes"])
        self.assertEqual(code, 0)
        self.assertIn("Cancelled", output)
        self.assertEqual(manifests.inventory(self.root), [])

    def test_unknown_create_is_never_adopted_and_children_are_retained(self):
        self.handlers["ecs-service"].before_create = lambda: (_ for _ in ()).throw(
            EndpointConnectionError(endpoint_url="offline"))
        with self.assertRaises(EndpointConnectionError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        parent = next(item for item in run["resources"] if item["type"] == "ecs-service")
        self.assertEqual(parent["status"], "CREATING")
        self.assertIsNone(parent["id"])
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertTrue(any("uncertain creation" in item for item in results))
        self.assertEqual(self.events, [])

    def test_returned_id_without_evidence_is_retained_for_investigation(self):
        with patch.object(self.handlers["ecs-service"], "create_configured",
                          return_value=CreatedResource("ecs-service-reported", "")):
            with self.assertRaisesRegex(ValueError, "without evidence"):
                self.create_run()
        parent = next(item for item in manifests.inventory(self.root)[0]["resources"]
                      if item["type"] == "ecs-service")
        self.assertEqual(parent["id"], "ecs-service-reported")
        self.assertEqual(parent["status"], "UNVERIFIED")
        self.assertFalse(parent["created"])
        self.assertTrue(self.handlers["vpc"].resources)

    def test_async_service_timeout_stops_before_deleting_children_and_resumes_without_retry(self):
        run = self.create_run()
        service = self.handlers["ecs-service"]
        service.pending = True
        code, _, errors = self.invoke(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("five-minute wait", errors)
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "ecs-service")
        self.assertEqual(parent["status"], "DELETE_PENDING")
        self.assertTrue(parent["delete_acknowledged"])
        self.assertEqual(self.events, ["ecs-service"])
        service.resources.clear()
        code, _, errors = self.invoke(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 0, errors)
        self.assertEqual(self.events.count("ecs-service"), 1)

    def test_unknown_delete_does_not_retry(self):
        run = self.create_run()
        with patch.object(self.handlers["ecs-service"], "delete",
                          side_effect=EndpointConnectionError(endpoint_url="offline")) as delete:
            self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 1)
            self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 1)
            self.assertEqual(delete.call_count, 1)
        self.assertEqual(self.events, [])

    def test_interruption_preserves_acknowledged_state(self):
        run = self.create_run()
        with patch("aws_cli.executor.sleep", side_effect=KeyboardInterrupt):
            self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 130)
        parent = next(item for item in manifests.load(self.root, run["run_id"])["resources"]
                      if item["type"] == "ecs-service")
        self.assertTrue(parent["delete_acknowledged"])
        self.assertEqual(parent["status"], "DELETE_PENDING")
        self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 0)
        self.assertEqual(self.events.count("ecs-service"), 1)

    def test_acknowledged_inactive_cluster_resumes_without_tags_or_another_delete(self):
        import json
        from aws_cli.handlers.ecs import ECSClusterHandler
        run = self.create_run("ecs-cluster")
        record = run["resources"][0]
        arn = f"arn:aws:ecs:us-east-1:325880643273:cluster/{record['name']}"
        record.update(id=arn, status="DELETE_PENDING", delete_verified=True, delete_acknowledged=True,
                      creation_identity=json.dumps({"arn": arn, "name": record["name"], "request_id": "created"}))
        manifests.save(self.root, run)
        client = self.session.client.return_value
        client.describe_clusters.return_value = {
            "clusters": [{"clusterArn": arn, "status": "INACTIVE",
                          "registeredContainerInstancesCount": 0,
                          "runningTasksCount": 0, "pendingTasksCount": 0}], "failures": [],
        }
        client.list_services.return_value = {"serviceArns": []}
        client.list_container_instances.return_value = {"containerInstanceArns": []}
        client.list_tasks.return_value = {"taskArns": []}
        with patch.dict(registry.HANDLERS, {"ecs-cluster": ECSClusterHandler()}):
            self.assertEqual(self.invoke(["status", "--run", run["run_id"], "--recover"])[0], 1)
            code, _, errors = self.invoke(["delete", "--run", run["run_id"], "--yes"])
            self.assertEqual(code, 0, errors)
        saved = manifests.load(self.root, run["run_id"])["resources"][0]
        self.assertEqual(saved["status"], "DELETION_ASSUMED")
        self.assertTrue(executor.asg_absence_observed(saved))
        client.list_tags_for_resource.assert_not_called()
        client.delete_cluster.assert_not_called()

    def test_identity_or_ownership_mismatch_blocks_whole_bundle_before_mutation(self):
        run = self.create_run()
        service = self.handlers["ecs-service"]
        service.changed_identity = True
        self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        self.assertEqual(self.events, [])
        service.changed_identity = False
        next(iter(service.resources.values()))["run-id"] = "other"
        self.assertEqual(self.invoke(["tag", "--run", run["run_id"], "--set", "purpose=test", "--yes"])[0], 1)

    def test_tag_readback_failure_stays_pending_and_recovers_only_after_verified(self):
        run = self.create_run()
        service = self.handlers["ecs-service"]
        service.readback_wrong = True
        self.assertEqual(self.invoke(["tag", "--run", run["run_id"], "--set", "purpose=test", "--yes"])[0], 1)
        parent = next(item for item in manifests.load(self.root, run["run_id"])["resources"]
                      if item["type"] == "ecs-service")
        self.assertEqual(parent["status"], "TAG_PENDING")
        service.readback_wrong = False
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertFalse(unresolved, results)

    def test_child_cannot_be_selected_independently(self):
        run = self.create_run()
        child = next(item for item in run["resources"] if item["type"] == "subnet")
        with self.assertRaisesRegex(ValueError, "independently"):
            executor.change(self.session, self.root, run, [child], "delete")
        self.assertEqual(self.events, [])

    def test_missing_graph_and_dry_run_never_mutate(self):
        run = self.create_run()
        code, _, errors = self.invoke(["delete", "--run", run["run_id"], "--dry-run"])
        self.assertEqual(code, 0, errors)
        self.assertEqual(self.events, [])
        parent = next(item for item in run["resources"] if item["type"] == "ecs-service")
        parent["dependencies"].pop()
        manifests.save(self.root, run)
        self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        self.assertEqual(self.events, [])

    def test_task_definition_deregistration_is_checkpointed_before_permanent_delete(self):
        run = self.create_run("ecs-task-definition")
        definition = self.handlers["ecs-task-definition"]
        original_save = manifests.save
        interrupted = False

        def save(root, manifest):
            nonlocal interrupted
            original_save(root, manifest)
            record = manifest["resources"][0]
            if record.get("deregister_acknowledged") and not record.get("permanent_delete_requested") and not interrupted:
                interrupted = True
                raise KeyboardInterrupt

        with patch("aws_cli.manifests.save", side_effect=save):
            self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 130)
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("repeat delete", results[0])
        code, _, errors = self.invoke(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 0, errors)
        self.assertEqual(self.events, ["deregister", "ecs-task-definition"])
        self.assertFalse(definition.resources)

    def test_task_definition_unknown_permanent_delete_is_never_retried(self):
        run = self.create_run("ecs-task-definition")
        with patch.object(self.handlers["ecs-task-definition"], "request_deletion",
                          side_effect=EndpointConnectionError(endpoint_url="offline")) as request:
            self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 1)
            self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 1)
            self.assertEqual(request.call_count, 1)
        saved = manifests.load(self.root, run["run_id"])["resources"][0]
        self.assertTrue(saved["deregister_acknowledged"])
        self.assertTrue(saved["permanent_delete_requested"])
        self.assertNotIn("delete_acknowledged", saved)

    def test_confirmed_permanent_deletion_rejection_can_be_retried_without_deregistration(self):
        from aws_cli.handlers.ecs import ECSDeleteRejected
        run = self.create_run("ecs-task-definition")
        with patch.object(self.handlers["ecs-task-definition"], "request_deletion",
                          side_effect=ECSDeleteRejected("still referenced")):
            self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        saved = manifests.load(self.root, run["run_id"])["resources"][0]
        self.assertNotIn("permanent_delete_requested", saved)
        self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 0)
        self.assertEqual(self.events.count("deregister"), 1)

    def test_partial_child_failure_keeps_parent_pending_and_blocks_unknown_retry(self):
        run = self.create_run()
        with patch.object(self.handlers["security-group"], "delete",
                          side_effect=EndpointConnectionError(endpoint_url="offline")) as delete:
            self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 1)
            self.assertEqual(self.invoke(["delete", "--run", run["run_id"], "--yes"])[0], 1)
            self.assertEqual(delete.call_count, 1)
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "ecs-service")
        self.assertEqual(parent["status"], "BUNDLE_CLEANUP_PENDING")
        self.assertTrue(self.handlers["vpc"].resources)
        self.assertTrue(self.handlers["subnet"].resources)

    def test_reappearance_clears_absence_observations(self):
        run = self.create_run("ecs-cluster")
        record = run["resources"][0]
        record.update(status="DELETE_PENDING", delete_verified=True, delete_acknowledged=True)
        self.handlers["ecs-cluster"].resources.clear()
        self.assertFalse(ecs_executor.observe_deletion(self.session, self.root, run, record))
        self.advance(60)
        self.assertFalse(ecs_executor.observe_deletion(self.session, self.root, run, record))
        self.handlers["ecs-cluster"].resources[record["id"]] = dict(record["ownership_tags"])
        self.assertFalse(ecs_executor.observe_deletion(self.session, self.root, run, record))
        self.assertNotIn("absence_observations", record)

    def test_observation_access_error_is_not_absence(self):
        run = self.create_run("ecs-cluster")
        record = run["resources"][0]
        record.update(status="DELETE_PENDING", delete_verified=True, delete_acknowledged=True)
        with patch.object(self.handlers["ecs-cluster"], "deletion_observation", side_effect=ValueError("AccessDenied")):
            with self.assertRaisesRegex(ValueError, "AccessDenied"):
                ecs_executor.observe_deletion(self.session, self.root, run, record)
        self.assertNotIn("absence_observations", record)


if __name__ == "__main__":
    unittest.main()
