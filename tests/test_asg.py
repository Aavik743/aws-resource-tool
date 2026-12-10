"""Offline ASG request and managed-bundle tests."""

import io
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.config import Config
from botocore.exceptions import EndpointConnectionError
from botocore.stub import Stubber

from aws_cli import executor, manifests, registry
from aws_cli.cli import main
from aws_cli.handlers.asg import AutoScalingGroupHandler, LaunchTemplateHandler
from aws_cli.models import CreatedResource, Dependency
from test_instance_bundle import NetworkHandler

ROLE_ARN = ("arn:aws:iam::325880643273:role/aws-service-role/autoscaling.amazonaws.com/"
            "AWSServiceRoleForAutoScaling")


class AutoScalingRequestTests(unittest.TestCase):
    def setUp(self):
        boto = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                             region_name="us-east-1")
        self.client = boto.client("autoscaling", config=Config(retries={"total_max_attempts": 1}))
        self.stubber = Stubber(self.client)
        self.stubber.activate()
        self.addCleanup(self.stubber.deactivate)
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        self.handler = AutoScalingGroupHandler()
        self.dependencies = {
            "v": Dependency("vpc", "vpc-1"),
            "s": Dependency("subnet", "subnet-1"),
            "g": Dependency("security-group", "sg-1"),
            "t": Dependency("asg-launch-template", "lt-1"),
        }

    def test_create_has_zero_desired_and_no_instance_api(self):
        tags = {"team": "omnitrix"}
        self.stubber.add_response("create_auto_scaling_group",
                                  {"ResponseMetadata": {"RequestId": "request-1"}}, {
            "AutoScalingGroupName": "group",
            "LaunchTemplate": {"LaunchTemplateId": "lt-1", "Version": "1"},
            "VPCZoneIdentifier": "subnet-1", "MinSize": 0, "DesiredCapacity": 0, "MaxSize": 1,
            "ServiceLinkedRoleARN": ROLE_ARN,
            "Tags": [
                {"ResourceId": "group", "ResourceType": "auto-scaling-group",
                 "Key": key, "Value": value, "PropagateAtLaunch": False}
                for key, value in (("Name", "group"), ("team", "omnitrix"))
            ],
        })
        receipt = self.handler.create_for_bundle(self.session, "group", tags, self.dependencies, ROLE_ARN)
        self.assertEqual(receipt.resource_id, "group")
        self.assertIn("request-1", receipt.identity)
        self.stubber.assert_no_pending_responses()
        self.session.client.assert_called_once()
        self.assertEqual(self.session.client.call_args.args[0], "autoscaling")
        self.assertEqual(self.session.client.call_args.kwargs["config"].retries["total_max_attempts"], 1)

    def test_template_uses_only_recorded_private_security_group(self):
        boto = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                             region_name="us-east-1")
        ec2 = boto.client("ec2", config=Config(retries={"total_max_attempts": 1}))
        session = Mock(region_name="us-east-1")
        session.client.return_value = ec2
        with Stubber(ec2) as stubber:
            stubber.add_response("create_launch_template", {"LaunchTemplate": {
                "LaunchTemplateId": "lt-0123456789abcdef0", "LaunchTemplateName": "template",
            }}, {
                "ClientToken": "template", "LaunchTemplateName": "template",
                "LaunchTemplateData": {"ImageId": "ami-12345678", "InstanceType": "t3.micro",
                                       "NetworkInterfaces": [{
                                           "DeviceIndex": 0, "Groups": ["sg-1"],
                                           "AssociatePublicIpAddress": False,
                                           "DeleteOnTermination": True,
                                       }]},
                "TagSpecifications": [{"ResourceType": "launch-template", "Tags": [
                    {"Key": "Name", "Value": "template"}, {"Key": "team", "Value": "omnitrix"},
                ]}],
            })
            receipt = LaunchTemplateHandler().create_for_bundle(
                session, "template", {"team": "omnitrix"},
                {"v": self.dependencies["v"], "s": self.dependencies["s"], "g": self.dependencies["g"]},
                {"image_id": "ami-12345678"}, "t3.micro")
            self.assertEqual(receipt.resource_id, "lt-0123456789abcdef0")
            stubber.assert_no_pending_responses()

    def test_changed_capacity_or_template_blocks_identity(self):
        expected = {"name": "group", "subnet": "subnet-1", "template": "lt-1", "role": ROLE_ARN}
        group = {"AutoScalingGroupName": "group", "VPCZoneIdentifier": "subnet-1",
                 "MinSize": 0, "DesiredCapacity": 0, "MaxSize": 1, "Instances": [],
                 "ServiceLinkedRoleARN": ROLE_ARN,
                 "LaunchTemplate": {"LaunchTemplateId": "lt-1", "Version": "1"}}
        self.assertTrue(self.handler._matches(group, expected))
        for change in ({"DesiredCapacity": 1}, {"Instances": [{"InstanceId": "i-1"}]},
                       {"LaunchTemplate": {"LaunchTemplateId": "lt-other", "Version": "1"}}):
            self.assertFalse(self.handler._matches({**group, **change}, expected))

    def test_identity_readback_and_replacement_are_checked(self):
        import json
        expected = {"name": "group", "subnet": "subnet-1", "template": "lt-1",
                    "role": ROLE_ARN, "request_id": "request-1"}
        arn = ("arn:aws:autoscaling:us-east-1:325880643273:autoScalingGroup:"
               "12345678-1234-1234-1234-123456789012:autoScalingGroupName/group")
        group = {"AutoScalingGroupName": "group", "AutoScalingGroupARN": arn,
                 "VPCZoneIdentifier": "subnet-1", "MinSize": 0, "DesiredCapacity": 0,
                 "MaxSize": 1, "Instances": [], "ServiceLinkedRoleARN": ROLE_ARN,
                 "LaunchTemplate": {"LaunchTemplateId": "lt-1", "Version": "1"},
                 "Tags": [{"Key": "team", "Value": "omnitrix"}]}
        with patch.object(self.handler, "_group", return_value=group) as describe:
            identity = self.handler.capture_identity(self.session, "group", json.dumps(expected))
            self.assertTrue(self.handler.matches_identity(self.session, "group", identity))
            self.assertEqual(self.handler.read_tags(self.session, "group"), {"team": "omnitrix"})
            describe.return_value = {**group, "AutoScalingGroupARN": arn.replace("12345678", "87654321")}
            self.assertFalse(self.handler.matches_identity(self.session, "group", identity))

    def test_tag_updates_and_nonforce_deletion_use_service_apis(self):
        self.stubber.add_response("create_or_update_tags", {}, {"Tags": [{
            "ResourceId": "group", "ResourceType": "auto-scaling-group",
            "Key": "purpose", "Value": "test", "PropagateAtLaunch": False,
        }]})
        self.stubber.add_response("delete_tags", {}, {"Tags": [{
            "ResourceId": "group", "ResourceType": "auto-scaling-group", "Key": "old",
        }]})
        self.stubber.add_response("delete_auto_scaling_group", {}, {
            "AutoScalingGroupName": "group", "ForceDelete": False,
        })
        self.handler.update_tags(self.session, "group", {"purpose": "test", "old": None})
        self.handler.delete(self.session, "group")
        self.stubber.assert_no_pending_responses()

    def test_incomplete_group_description_is_not_absence(self):
        session = Mock()
        session.client.return_value.describe_auto_scaling_groups.return_value = {}
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.handler.exists(session, "group")


class AutoScalingBundleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.session = Mock(region_name="us-east-1")
        self.events = []
        self.clock = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.networks = {kind: NetworkHandler(kind, self.events)
                         for kind in ("vpc", "subnet", "security-group")}
        self.template = LaunchTemplateHandler()
        self.asg = AutoScalingGroupHandler()
        self.alive = {"template": False, "asg": False}
        self.resource_tags = {}
        self.group_delete_pending = False
        handlers = {**registry.HANDLERS, **self.networks, "asg": self.asg,
                    "asg-launch-template": self.template}
        self.plan = executor.asg_plan()
        self.kinds = [item.kind for item in self.plan]
        self.bundle = {"image_id": "ami-12345678", "instance_type": "t3.micro",
                       "service_linked_role_arn": ROLE_ARN,
                       "accept_best_effort": True, "accept_best_effort_cleanup": True}
        patches = [
            patch.dict(registry.HANDLERS, handlers, clear=True),
            patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}),
            patch("aws_cli.executor.now", side_effect=lambda: self.clock.isoformat()),
            patch("aws_cli.executor.monotonic",
                  side_effect=lambda: (self.clock - datetime(2030, 1, 1, tzinfo=timezone.utc)).total_seconds()),
            patch("aws_cli.executor.sleep", side_effect=self.advance_clock),
            patch.object(handlers["ec2-instance"], "image", return_value={"image_id": "ami-12345678"}),
            patch.object(handlers["ec2-instance"], "availability_zone", return_value="us-east-1a"),
            patch.object(self.template, "create_for_bundle", side_effect=self.create_template),
            patch.object(self.template, "exists", side_effect=lambda *args: self.alive["template"]),
            patch.object(self.template, "matches_identity", return_value=True),
            patch.object(self.template, "read_tags", side_effect=lambda *args: dict(self.resource_tags["template"])),
            patch.object(self.template, "update_tags", side_effect=lambda session, rid, changes:
                         self.update_tags("template", changes)),
            patch.object(self.template, "delete", side_effect=self.delete_template),
            patch.object(self.asg, "verify_role"),
            patch.object(self.asg, "create_for_bundle", side_effect=self.create_group),
            patch.object(self.asg, "capture_identity", return_value="captured"),
            patch.object(self.asg, "exists", side_effect=lambda *args: self.alive["asg"]),
            patch.object(self.asg, "matches_identity", return_value=True),
            patch.object(self.asg, "read_tags", side_effect=lambda *args: dict(self.resource_tags["asg"])),
            patch.object(self.asg, "update_tags", side_effect=lambda session, rid, changes:
                         self.update_tags("asg", changes)),
            patch.object(self.asg, "delete", side_effect=self.delete_group),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def advance_clock(self, seconds):
        self.clock += timedelta(seconds=seconds)

    def test_one_delete_command_cleans_up_entire_bundle(self):
        run = self.create_run()
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["delete", "--run", run["run_id"], "--yes"]), 0)
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(self.events, ["asg", "template", "security-group", "subnet", "vpc"])
        self.assertTrue(all(item["status"] == "DELETION_ASSUMED" for item in saved["resources"]))
        self.assertTrue(all(executor.asg_absence_observed(item) for item in saved["resources"]))
        self.assertGreaterEqual((self.clock - datetime(2030, 1, 1, tzinfo=timezone.utc)).total_seconds(), 600)

    def test_cli_resumes_interrupted_child_without_repeating_delete_request(self):
        run = self.create_run()

        def interrupt(seconds):
            saved = manifests.load(self.root, run["run_id"])
            if saved["resources"][-2]["status"] == "DELETE_PENDING":
                self.assertEqual(saved["resources"][-1]["status"], "BUNDLE_CLEANUP_PENDING")
                raise KeyboardInterrupt
            self.advance_clock(seconds)

        with patch("aws_cli.executor.sleep", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        self.assertEqual(self.events, ["asg", "template"])
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["delete", "--run", run["run_id"], "--yes"]), 0)
        self.assertEqual(self.events, ["asg", "template", "security-group", "subnet", "vpc"])
        self.assertTrue(all(item["status"] == "DELETION_ASSUMED"
                            for item in manifests.load(self.root, run["run_id"])["resources"]))

    def test_cli_resumes_acknowledged_pending_group_without_repeating_request(self):
        run = self.create_run()
        self.group_delete_pending = True
        with self.assertRaisesRegex(ValueError, "timed out"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.assertEqual(self.events, ["asg"])
        self.alive["asg"] = False
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["delete", "--run", run["run_id"], "--yes"]), 0)
        self.asg.delete.assert_called_once()
        self.assertEqual(self.events, ["asg", "template", "security-group", "subnet", "vpc"])

    def test_group_reappearing_during_child_wait_blocks_network_cleanup(self):
        run = self.create_run()

        def reappear(seconds):
            if self.events == ["asg", "template"]:
                self.alive["asg"] = True
            self.advance_clock(seconds)

        with patch("aws_cli.executor.sleep", side_effect=reappear):
            with self.assertRaisesRegex(ValueError, "ASG absence is unverified"):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(saved["resources"][-1]["status"], "BUNDLE_CLEANUP_PENDING")
        self.assertEqual(saved["resources"][-2]["status"], "DELETE_PENDING")
        self.assertEqual(self.events, ["asg", "template"])

    def create_template(self, session, name, tags, dependencies, image, instance_type):
        run = manifests.inventory(self.root)[0]
        template = next(item for item in run["resources"] if item["type"] == "asg-launch-template")
        self.assertEqual(template["status"], "CREATING")
        self.assertTrue(template["managed_parent"])
        self.alive["template"] = True
        self.resource_tags["template"] = dict(tags)
        return CreatedResource("lt-1", "template-identity")

    def create_group(self, session, name, tags, dependencies, role_arn):
        run = manifests.inventory(self.root)[0]
        template = next(item for item in run["resources"] if item["type"] == "asg-launch-template")
        self.assertEqual(template["id"], "lt-1")
        self.assertEqual(template["status"], "ACTIVE")
        self.alive["asg"] = True
        self.resource_tags["asg"] = dict(tags)
        return CreatedResource("group", "request-evidence")

    def update_tags(self, kind, changes):
        for key, value in changes.items():
            if value is None:
                self.resource_tags[kind].pop(key, None)
            else:
                self.resource_tags[kind][key] = value

    def delete_group(self, *args):
        self.events.append("asg")
        if not self.group_delete_pending:
            self.alive["asg"] = False

    def delete_template(self, *args):
        self.events.append("template")
        self.alive["template"] = False

    def create_run(self):
        run_id = executor.create(self.session, self.root, self.kinds, {}, plan=self.plan,
                                 bundle=self.bundle)
        return manifests.load(self.root, run_id)

    def observe_twice(self, run_id):
        for _ in range(2):
            self.clock += timedelta(seconds=60)
            _, unresolved = executor.recover(self.session, self.root, run_id)
            self.assertTrue(unresolved)

    def selected(self, run_id):
        run = manifests.load(self.root, run_id)
        return run, [item for item in run["resources"]
                     if item["status"] in ("ACTIVE", "BUNDLE_CLEANUP_PENDING")]

    def test_tag_and_delete_follow_graph(self):
        run = self.create_run()
        parent = run["resources"][-1]
        self.assertEqual(parent["type"], "asg")
        self.assertTrue(all(item["managed_parent"] == parent["key"] for item in run["resources"][:-1]))
        with self.assertRaisesRegex(ValueError, "independently"):
            executor.change(self.session, self.root, run, [run["resources"][0]], "delete")
        executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "test"})
        self.assertEqual(self.resource_tags["asg"]["purpose"], "test")
        self.assertEqual(self.resource_tags["template"]["purpose"], "test")
        executor.change(self.session, self.root, run, run["resources"], "delete")
        self.assertEqual(self.events, ["asg", "template", "security-group", "subnet", "vpc"])
        saved = manifests.load(self.root, run["run_id"])
        self.assertTrue(all(item["status"] == "DELETION_ASSUMED" for item in saved["resources"]))

    def test_group_pending_blocks_children_then_recovery_resumes(self):
        run = self.create_run()
        self.group_delete_pending = True
        with self.assertRaisesRegex(ValueError, "timed out"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.assertEqual(self.events, ["asg"])
        self.alive["asg"] = False
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.observe_twice(run["run_id"])
        run = manifests.load(self.root, run["run_id"])
        self.assertEqual(run["resources"][-1]["status"], "BUNDLE_CLEANUP_PENDING")
        run, selected = self.selected(run["run_id"])
        executor.change(self.session, self.root, run, selected, "delete")
        self.assertEqual(self.events, ["asg", "template", "security-group", "subnet", "vpc"])

    def test_ambiguous_create_never_retries_or_deletes_children(self):
        self.asg.create_for_bundle.side_effect = EndpointConnectionError(endpoint_url="https://example.invalid")
        with self.assertRaises(EndpointConnectionError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][-1]["status"], "CREATING")
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        with self.assertRaisesRegex(ValueError, "independently"):
            executor.change(self.session, self.root, run, run["resources"][:-1], "delete")
        self.asg.create_for_bundle.assert_called_once()
        self.assertEqual(self.events, [])

    def test_missing_role_stops_before_creating_network(self):
        self.asg.verify_role.side_effect = ValueError("role missing")
        with self.assertRaisesRegex(ValueError, "role missing"):
            self.create_run()
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertTrue(all(not handler.resources for handler in self.networks.values()))
        self.template.create_for_bundle.assert_not_called()

    def test_ambiguous_template_creation_preserves_children(self):
        self.template.create_for_bundle.side_effect = EndpointConnectionError(endpoint_url="https://example.invalid")
        with self.assertRaises(EndpointConnectionError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][-2]["status"], "CREATING")
        self.assertEqual(run["resources"][-1]["status"], "PLANNED")
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.asg.create_for_bundle.assert_not_called()

    def test_template_cleanup_failure_preserves_parent_pending(self):
        run = self.create_run()
        self.template.delete.side_effect = EndpointConnectionError(endpoint_url="https://example.invalid")
        with self.assertRaises(EndpointConnectionError):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(saved["resources"][-1]["status"], "BUNDLE_CLEANUP_PENDING")
        self.assertEqual(saved["resources"][-2]["status"], "DELETE_PENDING")
        self.assertEqual(self.events, ["asg"])
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        saved = manifests.load(self.root, run["run_id"])
        with self.assertRaisesRegex(ValueError, "unknown"):
            executor.change(self.session, self.root, saved,
                            [item for item in saved["resources"] if item["status"] != "DELETION_ASSUMED"],
                            "delete")
        self.template.delete.assert_called_once()

    def test_reappearing_template_blocks_remaining_network_cleanup(self):
        run = self.create_run()
        wait = executor.wait_asg_deletion

        def reappear(*args):
            wait(*args)
            if args[-1]["type"] == "asg-launch-template":
                self.alive["template"] = True

        with patch("aws_cli.executor.wait_asg_deletion", side_effect=reappear):
            with self.assertRaisesRegex(ValueError, "previously absent"):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        self.assertEqual(self.events, ["asg", "template"])

    def test_unstarted_parent_allows_recovery_of_created_network(self):
        vpc = self.networks["vpc"]
        with patch.object(vpc, "matches_identity", side_effect=[True, False]):
            with self.assertRaisesRegex(ValueError, "identity has changed"):
                self.create_run()
        run = manifests.inventory(self.root)[0]
        executor.recover(self.session, self.root, run["run_id"])
        run = manifests.load(self.root, run["run_id"])
        self.assertEqual(run["resources"][-1]["status"], "CANCELLED")
        executor.change(self.session, self.root, run, [run["resources"][0]], "delete")
        run = manifests.load(self.root, run["run_id"])
        self.assertEqual(run["resources"][0]["status"], "DELETION_ASSUMED")
        self.assertEqual(run["resources"][-1]["status"], "CANCELLED")

    def test_cli_resumes_existing_cleanup_pending_parent(self):
        run = self.create_run()
        self.group_delete_pending = True
        with self.assertRaisesRegex(ValueError, "timed out"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.alive["asg"] = False
        executor.recover(self.session, self.root, run["run_id"])
        self.observe_twice(run["run_id"])
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["delete", "--run", run["run_id"], "--yes"]), 0)
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(saved["resources"][-1]["status"], "DELETION_ASSUMED")
        self.asg.delete.assert_called_once()

    def test_requested_cli_lifecycle_completes_with_one_delete(self):
        common = ["--env-file", ".env", "--region", "us-east-1"]
        output = io.StringIO()
        errors = io.StringIO()
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                patch("builtins.input", return_value="y"), \
                redirect_stdout(output), redirect_stderr(errors):
            self.assertEqual(main(["create", *common, "--types", "asg",
                                   "--ami-id", "ami-03131b864b200af53", "--instance-type", "t3.micro",
                                   "--service-linked-role-arn", ROLE_ARN, "--accept-asg-risks",
                                   "--accept-asg-cleanup-risks"]), 0)
            run_id = manifests.inventory(self.root)[0]["run_id"]
            self.assertIn(f"Run completed: {run_id}", output.getvalue())
            self.assertEqual(main(["tag", *common, "--run", run_id, "--set", "purpose=validation"]), 0)
            self.assertEqual(self.resource_tags["asg"]["purpose"], "validation")
            self.assertEqual(self.resource_tags["template"]["purpose"], "validation")
            self.assertEqual(main(["delete", *common, "--run", run_id]), 0)
            self.assertEqual(main(["status", *common, "--run", run_id, "--recover"]), 1)
            self.assertEqual(main(["status", *common, "--run", run_id]), 0)
        saved = manifests.load(self.root, run_id)
        self.assertEqual(self.events, ["asg", "template", "security-group", "subnet", "vpc"])
        self.assertTrue(all(item["status"] == "DELETION_ASSUMED" for item in saved["resources"]))
        self.assertEqual(errors.getvalue(), "")
        self.assertIn("ASG cleanup remains best-effort", output.getvalue())

    def test_cli_creates_bundle_with_both_explicit_risk_flags(self):
        output = io.StringIO()
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                redirect_stdout(output), redirect_stderr(io.StringIO()):
            result = main(["create", "--types", "asg", "--ami-id", "ami-12345678",
                           "--instance-type", "t3.micro", "--service-linked-role-arn", ROLE_ARN,
                           "--accept-asg-risks", "--accept-asg-cleanup-risks", "--yes"])
        self.assertEqual(result, 0)
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][-1]["status"], "ACTIVE")
        self.assertIn("No instances are launched", output.getvalue())

    def test_observations_less_than_a_minute_apart_do_not_advance(self):
        run = self.create_run()
        with patch("aws_cli.executor.sleep", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        self.clock += timedelta(seconds=59)
        executor.recover(self.session, self.root, run["run_id"])
        parent = manifests.load(self.root, run["run_id"])["resources"][-1]
        self.assertEqual(parent["status"], "DELETE_PENDING")
        self.assertEqual(parent["absence_observations"], 1)

    def test_explicit_approval_is_required_even_with_yes(self):
        with patch("builtins.input", return_value="n"), patch("aws_cli.cli.create_session") as session, \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["create", "--types", "asg", "--ami-id", "ami-12345678",
                                   "--instance-type", "t3.micro", "--service-linked-role-arn", ROLE_ARN,
                                   "--yes"]), 0)
        session.assert_not_called()

    def test_cleanup_risk_requires_separate_approval(self):
        with patch("builtins.input", return_value="n"), patch("aws_cli.cli.create_session") as session, \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["create", "--types", "asg", "--ami-id", "ami-12345678",
                                   "--instance-type", "t3.micro", "--service-linked-role-arn", ROLE_ARN,
                                   "--accept-asg-risks", "--yes"]), 0)
        session.assert_not_called()

    def test_launch_template_is_not_a_standalone_target(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["create", "--types", "asg-launch-template", "--yes"]), 1)


if __name__ == "__main__":
    unittest.main()
