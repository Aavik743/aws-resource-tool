"""Offline tests for managed instance bundle checkpoints and cleanup."""

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError, EndpointConnectionError

from aws_cli import executor, manifests, registry
from aws_cli.handlers.ec2_instance import InstanceHandler, InstanceReceipt
from aws_cli.models import CreatedResource


class NetworkHandler:
    def __init__(self, kind, events):
        self.kind = kind
        self.events = events
        self.resources = {}

    def create(self, session, name, tags, dependencies):
        resource_id = f"{self.kind}-1"
        self.resources[resource_id] = dict(tags)
        return CreatedResource(resource_id, resource_id)

    def create_in_zone(self, session, name, tags, dependencies, zone):
        self.created_zone = zone
        return self.create(session, name, tags, dependencies)

    def verify_zone(self, session, resource_id, zone):
        self.verified_zone = zone

    def exists(self, session, resource_id):
        return resource_id in self.resources

    def matches_identity(self, session, resource_id, identity):
        return resource_id == identity

    def read_tags(self, session, resource_id):
        return dict(self.resources[resource_id])

    def update_tags(self, session, resource_id, changes):
        for key, value in changes.items():
            if value is None:
                self.resources[resource_id].pop(key, None)
            else:
                self.resources[resource_id][key] = value

    def delete(self, session, resource_id):
        self.events.append(self.kind)
        del self.resources[resource_id]


class InstanceBundleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.session = Mock(region_name="us-east-1")
        self.events = []
        self.networks = {kind: NetworkHandler(kind, self.events)
                         for kind in ("vpc", "subnet", "security-group")}
        self.instance = InstanceHandler()
        self.owner = {}
        self.tags = {}
        self.children = {
            "network_interfaces": ["eni-1"],
            "volumes": {"/dev/sda1": {"id": "vol-1", "delete_on_termination": True}},
            "network_interface_delete_on_termination": True,
            "missing_receipt_evidence": True,
            "state": "running",
        }
        handlers = {**registry.HANDLERS, **self.networks, "ec2-instance": self.instance}
        patches = [
            patch.dict(registry.HANDLERS, handlers, clear=True),
            patch.dict(registry.BLOCKED, {key: value for key, value in registry.BLOCKED.items()
                                         if key != "ec2-instance"}, clear=True),
            patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}),
            patch.object(self.instance, "image", return_value={"image_id": "ami-test"}),
            patch.object(self.instance, "availability_zone", return_value="us-east-1a"),
            patch.object(self.instance, "launch", side_effect=self.launch),
            patch.object(self.instance, "exists", return_value=True),
            patch.object(self.instance, "matches_identity", return_value=True),
            patch.object(self.instance, "read_tags", side_effect=lambda *args: dict(self.tags["i-1"])),
            patch.object(self.instance, "discover", side_effect=self.discover),
            patch.object(self.instance, "child_tags", side_effect=lambda *args: {
                key: dict(self.tags[key]) for key in ("eni-1", "vol-1")}),
            patch.object(self.instance, "update_tags", side_effect=self.update_tags),
            patch.object(self.instance, "terminate", side_effect=lambda *args, **kwargs: self.events.append("instance")),
            patch.object(self.instance, "deletion_observation", return_value=(True, "child absence unverified")),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        self.kinds = ["vpc", "subnet", "security-group", "ec2-instance"]
        self.plan = executor.plan_for_types(self.kinds, [
            "subnet=vpc", "security-group=vpc", "ec2-instance=vpc",
            "ec2-instance=subnet", "ec2-instance=security-group",
        ])

    def launch(self, session, name, tags, dependencies, image, instance_type):
        run = manifests.inventory(self.root)[0]
        self.assertEqual([item["status"] for item in run["resources"]],
                         ["ACTIVE", "ACTIVE", "ACTIVE", "CREATING"])
        parent = run["resources"][-1]
        self.assertTrue(all(item["managed_parent"] == parent["key"] for item in run["resources"][:-1]))
        self.owner = dict(tags)
        self.tags = {key: dict(tags) for key in ("i-1", "eni-1", "vol-1")}
        return InstanceReceipt("i-1", "identity", {"network_interfaces": [], "volumes": []})

    def discover(self, session, resource_id, identity, ownership, receipt, checkpoint, **kwargs):
        run = manifests.inventory(self.root)[0]
        parent = run["resources"][-1]
        self.assertEqual(parent["id"], "i-1")
        self.assertEqual(parent["creation_identity"], "identity")
        checkpoint({"network_interfaces": ["eni-1"], "volumes": ["vol-1"], "status": "UNVERIFIED"})
        return self.children.copy()

    def update_tags(self, session, resource_id, changes):
        for key, value in changes.items():
            if value is None:
                self.tags[resource_id].pop(key, None)
            else:
                self.tags[resource_id][key] = value

    def create_run(self):
        run_id = executor.create(self.session, self.root, self.kinds, {}, plan=self.plan,
                                 bundle={"image_id": "ami-test", "instance_type": "t3.micro"})
        return manifests.load(self.root, run_id)

    def test_selects_instance_offering_before_network_creation(self):
        run = self.create_run()
        subnet = run["resources"][1]
        self.instance.availability_zone.assert_called_once_with(self.session, "t3.micro")
        self.assertEqual(subnet["availability_zone"], "us-east-1a")
        self.assertEqual(self.networks["subnet"].created_zone, "us-east-1a")
        self.assertEqual(self.networks["subnet"].verified_zone, "us-east-1a")

    def test_missing_offering_fails_before_network_creation(self):
        self.instance.availability_zone.side_effect = ValueError("No compatible availability zone")
        with self.assertRaisesRegex(ValueError, "No compatible availability zone"):
            self.create_run()
        self.assertEqual(list(self.root.glob("*.json")), [])
        self.assertTrue(all(not handler.resources for handler in self.networks.values()))
        self.instance.launch.assert_not_called()

    def test_explicit_unsupported_launch_can_clean_up_managed_network(self):
        self.instance.launch.side_effect = ClientError({
            "Error": {"Code": "Unsupported", "Message": "unsupported zone"},
            "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-1"},
        }, "RunInstances")
        with self.assertRaises(ClientError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][-1]["status"], "CANCELLED")
        self.events.clear()
        executor.change(self.session, self.root, run, run["resources"][:-1], "delete")
        self.assertEqual(self.events, ["security-group", "subnet", "vpc"])

    def test_other_or_incomplete_launch_errors_remain_uncertain(self):
        for error in (
                {"Error": {"Code": "Unsupported"}, "ResponseMetadata": {"HTTPStatusCode": 400}},
                {"Error": {"Code": "InternalError"}, "ResponseMetadata": {
                    "HTTPStatusCode": 500, "RequestId": "request-1"}}):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as directory:
                self.root = Path(directory)
                self.instance.launch.side_effect = ClientError(error, "RunInstances")
                with self.assertRaises(ClientError):
                    self.create_run()
                run = manifests.inventory(self.root)[0]
                self.assertEqual(run["resources"][-1]["status"], "CREATING")
                with self.assertRaisesRegex(ValueError, "independently"):
                    executor.change(self.session, self.root, run, run["resources"][:-1], "delete")

    def test_subnet_zone_mismatch_remains_unverified_during_recovery(self):
        with patch.object(self.networks["subnet"], "verify_zone",
                          side_effect=ValueError("Subnet zone mismatch")):
            with self.assertRaisesRegex(ValueError, "Subnet zone mismatch"):
                self.create_run()
            run = manifests.inventory(self.root)[0]
            self.assertEqual(run["resources"][1]["status"], "UNVERIFIED")
            with self.assertRaisesRegex(ValueError, "Subnet zone mismatch"):
                executor.recover(self.session, self.root, run["run_id"])
            self.instance.launch.assert_not_called()

    def test_grouped_tag_termination_and_best_effort_cleanup(self):
        run = self.create_run()
        children, parent = run["resources"][:-1], run["resources"][-1]
        self.assertEqual(parent["status"], "ACTIVE")
        with self.assertRaisesRegex(ValueError, "independently"):
            executor.change(self.session, self.root, run, [children[0]], "delete")
        with self.assertRaisesRegex(ValueError, "whole managed group"):
            executor.change(self.session, self.root, run, [parent], "tag", {"purpose": "test"})
        executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "test"})
        self.assertTrue(all(tags["purpose"] == "test" for tags in self.tags.values()))
        run = manifests.load(self.root, run["run_id"])
        with self.assertRaisesRegex(ValueError, "termination is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.assertEqual(self.events, ["instance"])
        run = manifests.load(self.root, run["run_id"])
        self.assertTrue(run["resources"][-1]["delete_acknowledged"])
        self.assertEqual(run["resources"][-1]["status"], "DELETE_PENDING")
        with patch("aws_cli.executor.now", side_effect=[
                "2026-12-09T00:00:00+00:00", "2026-12-09T00:01:00+00:00",
                "2026-12-09T00:02:00+00:00"]):
            for _ in range(3):
                _, unresolved = executor.recover(self.session, self.root, run["run_id"])
                self.assertTrue(unresolved)
        run = manifests.load(self.root, run["run_id"])
        self.assertEqual(run["resources"][-1]["status"], "DELETION_ASSUMED")
        with self.assertRaisesRegex(ValueError, "whole managed group"):
            executor.change(self.session, self.root, run, [run["resources"][0]], "delete")
        executor.change(self.session, self.root, run, run["resources"][:-1], "delete")
        self.assertEqual(self.events, ["instance", "security-group", "subnet", "vpc"])
        run = manifests.load(self.root, run["run_id"])
        self.assertEqual(run["resources"][-1]["status"], "DELETION_ASSUMED")
        self.assertTrue(all(item["status"] == "DELETED" for item in run["resources"][:-1]))

    def test_unknown_termination_is_never_retried_or_assumed(self):
        run = self.create_run()
        self.instance.terminate.side_effect = EndpointConnectionError(endpoint_url="https://ec2.invalid")
        with self.assertRaises(EndpointConnectionError):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("outcome unknown", results[-1])
        self.instance.terminate.assert_called_once()
        self.instance.deletion_observation.assert_not_called()
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][-1]["status"],
                         "DELETE_PENDING")

    def test_retained_child_stops_network_cleanup_after_best_effort_observations(self):
        run = self.create_run()
        with self.assertRaisesRegex(ValueError, "termination is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        with patch("aws_cli.executor.now", side_effect=[
                "2026-12-09T00:00:00+00:00", "2026-12-09T00:01:00+00:00",
                "2026-12-09T00:02:00+00:00"]):
            for _ in range(3):
                executor.recover(self.session, self.root, run["run_id"])
        run = manifests.load(self.root, run["run_id"])
        self.instance.deletion_observation.return_value = (False, "Recycle Bin retention")
        with self.assertRaisesRegex(ValueError, "Recycle Bin retention"):
            executor.change(self.session, self.root, run, run["resources"][:-1], "delete")
        self.assertEqual(self.events, ["instance"])
        saved = manifests.load(self.root, run["run_id"])["resources"][-1]
        self.assertEqual(saved["status"], "DELETE_PENDING")
        self.assertNotIn("absence_observations", saved)

    def test_interrupted_launch_retains_parent_and_blocks_network_deletion(self):
        self.instance.launch.side_effect = EndpointConnectionError(endpoint_url="https://ec2.invalid")
        with self.assertRaises(EndpointConnectionError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][-1]["status"], "CREATING")
        with self.assertRaisesRegex(ValueError, "independently"):
            executor.change(self.session, self.root, run, run["resources"][:-1], "delete")
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("uncertain creation", results[-1])

    def rejected_launch_fixture(self):
        self.instance.launch.side_effect = EndpointConnectionError(endpoint_url="https://ec2.invalid")
        with self.assertRaises(EndpointConnectionError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        parent = run["resources"][-1]
        event_id = "904fb4b3-a5a2-471f-8776-95f749381c0c"
        event = {
            "eventID": event_id, "eventName": "RunInstances", "eventSource": "ec2.amazonaws.com",
            "awsRegion": "us-east-1", "recipientAccountId": run["account"],
            "userIdentity": {"arn": run["caller_arn"]}, "errorCode": "Client.Unsupported",
            "eventTime": (datetime.fromisoformat(run["created_at"]) + timedelta(seconds=1)).isoformat(),
            "requestParameters": {
                "clientToken": parent["name"], "instanceType": "t3.micro",
                "instancesSet": {"items": [{"imageId": "ami-test", "minCount": 1, "maxCount": 1}]},
            },
        }
        cloudtrail, ec2 = Mock(), Mock()
        self.session.client.side_effect = lambda service, **kwargs: cloudtrail if service == "cloudtrail" else ec2
        cloudtrail.lookup_events.return_value = {"Events": [
            {"EventId": event_id, "CloudTrailEvent": json.dumps(event)},
        ]}
        ec2.describe_instances.return_value = {"Reservations": []}
        ec2.describe_network_interfaces.return_value = {"NetworkInterfaces": []}
        ec2.describe_volumes.return_value = {"Volumes": []}
        return run, event_id, event, cloudtrail, ec2

    def test_explicit_rejected_launch_recovery_requires_three_spaced_observations(self):
        run, event_id, _, _, _ = self.rejected_launch_fixture()
        start = datetime.fromisoformat(run["created_at"]) + timedelta(seconds=3)
        with patch("aws_cli.executor.now", side_effect=[
                start.isoformat(), (start + timedelta(seconds=60)).isoformat(),
                (start + timedelta(seconds=120)).isoformat()]):
            for expected in ("1/3", "2/3", "ready for network cleanup"):
                message, unresolved = executor.reconcile_rejected_launch(
                    self.session, self.root, run["run_id"], event_id)
                self.assertIn(expected, message)
                self.assertEqual(unresolved, expected != "ready for network cleanup")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(saved["resources"][-1]["status"], "CANCELLED")
        self.assertEqual(saved["resources"][-1]["launch_rejection"]["event_id"], event_id)
        executor.change(self.session, self.root, saved, saved["resources"][:-1], "delete")
        self.assertEqual(self.events, ["security-group", "subnet", "vpc"])

    def test_rejected_launch_recovery_fails_closed_for_wrong_evidence_or_children(self):
        run, event_id, event, cloudtrail, ec2 = self.rejected_launch_fixture()
        event["requestParameters"]["clientToken"] = "other-token"
        cloudtrail.lookup_events.return_value["Events"][0]["CloudTrailEvent"] = json.dumps(event)
        with self.assertRaisesRegex(ValueError, "CloudTrail"):
            executor.reconcile_rejected_launch(self.session, self.root, run["run_id"], event_id)
        event["requestParameters"]["clientToken"] = run["resources"][-1]["name"]
        cloudtrail.lookup_events.return_value["Events"][0]["CloudTrailEvent"] = json.dumps(event)
        ec2.describe_network_interfaces.return_value = {"NetworkInterfaces": [{"NetworkInterfaceId": "eni-other"}]}
        with self.assertRaisesRegex(ValueError, "resources observed"):
            executor.reconcile_rejected_launch(self.session, self.root, run["run_id"], event_id)
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][-1]["status"], "CREATING")
        self.assertEqual(self.events, [])

    def test_rejected_launch_recovery_rejects_another_attempt_and_resets_on_children(self):
        run, event_id, event, cloudtrail, ec2 = self.rejected_launch_fixture()
        start = datetime.fromisoformat(run["created_at"]) + timedelta(seconds=3)
        with patch("aws_cli.executor.now", return_value=start.isoformat()):
            executor.reconcile_rejected_launch(self.session, self.root, run["run_id"], event_id)
        ec2.describe_volumes.return_value = {"Volumes": [{"VolumeId": "vol-1"}]}
        with self.assertRaisesRegex(ValueError, "resources observed"):
            executor.reconcile_rejected_launch(self.session, self.root, run["run_id"], event_id)
        parent = manifests.load(self.root, run["run_id"])["resources"][-1]
        self.assertNotIn("rejection_observations", parent)
        ec2.describe_volumes.return_value = {"Volumes": []}
        other_event = {**event, "eventID": "other-event"}
        cloudtrail.lookup_events.side_effect = [
            {"Events": [{"EventId": event_id, "CloudTrailEvent": json.dumps(event)}]},
            {"Events": [{"EventId": event_id, "CloudTrailEvent": json.dumps(event)},
                        {"EventId": "other-event", "CloudTrailEvent": json.dumps(other_event)}]},
        ]
        with self.assertRaisesRegex(ValueError, "Another launch attempt"):
            executor.reconcile_rejected_launch(self.session, self.root, run["run_id"], event_id)
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][-1]["status"], "CREATING")

    def test_interrupted_network_creation_never_retries(self):
        for kind in ("vpc", "subnet", "security-group"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                self.root = Path(directory)
                for handler in self.networks.values():
                    handler.resources.clear()
                with patch.object(self.networks[kind], "create", side_effect=EndpointConnectionError(
                        endpoint_url="https://ec2.invalid")) as create:
                    with self.assertRaises(EndpointConnectionError):
                        self.create_run()
                    run = manifests.inventory(self.root)[0]
                    failed = next(item for item in run["resources"] if item["type"] == kind)
                    self.assertEqual(failed["status"], "CREATING")
                    _, unresolved = executor.recover(self.session, self.root, run["run_id"])
                    self.assertTrue(unresolved)
                    create.assert_called_once()
                    self.instance.launch.assert_not_called()

    def test_receipt_checkpoint_failure_leaves_uncertain_creation(self):
        save = manifests.save

        def fail_receipt(root, manifest):
            parent = manifest["resources"][-1]
            if parent["type"] == "ec2-instance" and parent["status"] == "UNVERIFIED":
                raise OSError("receipt checkpoint failed")
            return save(root, manifest)

        with patch("aws_cli.executor.manifests.save", side_effect=fail_receipt):
            with self.assertRaisesRegex(OSError, "receipt checkpoint failed"):
                self.create_run()
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][-1]["status"], "CREATING")
        self.assertIsNone(run["resources"][-1]["id"])
        self.instance.discover.assert_not_called()

    def test_ami_failure_occurs_before_network_creation(self):
        self.instance.image.side_effect = ValueError("unapproved AMI")
        with self.assertRaisesRegex(ValueError, "unapproved AMI"):
            self.create_run()
        self.assertEqual(list(self.root.glob("*.json")), [])
        self.assertTrue(all(not handler.resources for handler in self.networks.values()))
        self.instance.launch.assert_not_called()

    def test_failed_child_checkpoint_keeps_parent_unverified(self):
        self.instance.discover.side_effect = ValueError("child evidence missing")
        with self.assertRaisesRegex(ValueError, "child evidence missing"):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][-1]["status"], "UNVERIFIED")
        self.assertEqual(run["resources"][-1]["id"], "i-1")
        self.instance.terminate.assert_not_called()
        self.instance.discover.side_effect = self.discover
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertFalse(unresolved)
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][-1]["status"], "ACTIVE")

    def test_interrupted_child_tagging_is_not_retried_and_requires_readback(self):
        run = self.create_run()

        def partial_update(session, resource_id, changes):
            if resource_id == "vol-1":
                raise EndpointConnectionError(endpoint_url="https://ec2.invalid")
            self.update_tags(session, resource_id, changes)

        self.instance.update_tags.side_effect = partial_update
        with self.assertRaises(EndpointConnectionError):
            executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "test"})
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][-1]["status"], "TAG_PENDING")
        calls = self.instance.update_tags.call_count
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("child tags unverified", results[-1])
        self.assertEqual(self.instance.update_tags.call_count, calls)
        self.tags["vol-1"]["purpose"] = "test"
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertFalse(unresolved)
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][-1]["status"], "ACTIVE")


if __name__ == "__main__":
    unittest.main()
