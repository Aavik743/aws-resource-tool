"""Offline tests for standalone encrypted EBS volumes."""

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import ANY, Stubber

from aws_cli import executor, manifests, registry
from aws_cli.handlers.ec2_volume import VolumeHandler


class VolumeTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        self.client.describe_availability_zones.return_value = {"AvailabilityZones": [
            {"ZoneName": "us-east-1b", "RegionName": "us-east-1", "State": "available",
             "ZoneType": "availability-zone", "OptInStatus": "opt-in-not-required"},
            {"ZoneName": "us-east-1a", "RegionName": "us-east-1", "State": "available",
             "ZoneType": "availability-zone", "OptInStatus": "opt-in-not-required"},
        ]}
        self.volume = {
            "VolumeId": "vol-0123456789abcdef0", "CreateTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
            "AvailabilityZone": "us-east-1a", "State": "available", "Encrypted": True,
            "Size": 1, "VolumeType": "gp3", "Attachments": [], "Tags": [],
        }
        self.client.create_volume.return_value = self.volume
        self.client.describe_volumes.side_effect = lambda **kwargs: {"Volumes": [self.volume]}
        self.client.list_volumes_in_recycle_bin.return_value = {"Volumes": []}
        self.handler = VolumeHandler()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        guard = patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"})
        guard.start()
        self.addCleanup(guard.stop)
        blockers = {key: value for key, value in registry.BLOCKED.items() if key != "ec2-volume"}
        patcher = patch.dict(registry.BLOCKED, blockers, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def create_run(self):
        def capture_tags(**kwargs):
            self.volume["Tags"] = kwargs["TagSpecifications"][0]["Tags"]
            return self.volume
        self.client.create_volume.side_effect = capture_tags
        run_id = executor.create(self.session, self.root, ["ec2-volume"], {})
        return manifests.load(self.root, run_id)

    def test_create_identity_tags_and_delete_states(self):
        run = self.create_run()
        record = run["resources"][0]
        request = self.client.create_volume.call_args.kwargs
        self.assertEqual((request["AvailabilityZone"], request["Size"], request["VolumeType"]),
                         ("us-east-1a", 1, "gp3"))
        self.assertIs(request["Encrypted"], True)
        self.assertEqual(request["ClientToken"], record["name"])
        self.assertEqual(request["TagSpecifications"][0]["ResourceType"], "volume")
        self.assertEqual(record["status"], "ACTIVE")
        identity = json.loads(record["creation_identity"])
        self.assertEqual(identity["VolumeId"], self.volume["VolumeId"])
        self.assertTrue(self.handler.matches_identity(self.session, record["id"], record["creation_identity"]))
        self.handler.update_tags(self.session, record["id"], {"purpose": "test", "old": None})
        self.client.create_tags.assert_called_once_with(Resources=[record["id"]],
                                                       Tags=[{"Key": "purpose", "Value": "test"}])
        self.client.delete_tags.assert_called_once_with(Resources=[record["id"]], Tags=[{"Key": "old"}])
        self.client.delete_volume.side_effect = lambda **kwargs: self.volume.update(State="deleting")
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, [record], "delete")
        saved = manifests.load(self.root, run["run_id"])["resources"][0]
        self.assertTrue(saved["delete_acknowledged"])
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.volume["State"] = "deleted"
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("deletion unverified", results[0])
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][0]["status"], "DELETE_PENDING")

    def test_creation_pending_recovery_and_receipt_checkpoint(self):
        self.volume["State"] = "creating"
        def inspect_checkpoint(**kwargs):
            record = manifests.inventory(self.root)[0]["resources"][0]
            self.assertEqual(record["id"], self.volume["VolumeId"])
            self.assertEqual(record["status"], "UNVERIFIED")
            return {"Volumes": [self.volume]}
        self.client.describe_volumes.side_effect = inspect_checkpoint
        with self.assertRaisesRegex(ValueError, "provisioning is creating"):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.volume["State"] = "available"
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertFalse(unresolved)

    def test_second_precision_receipt_recovers_fractional_volume_time(self):
        self.volume["CreateTime"] = datetime(2026, 12, 9, 5, 22, 10, 669000, tzinfo=timezone.utc)
        self.volume["State"] = "creating"

        def create_receipt(**kwargs):
            self.volume["Tags"] = kwargs["TagSpecifications"][0]["Tags"]
            return {**self.volume, "CreateTime": self.volume["CreateTime"].replace(microsecond=0)}

        self.client.create_volume.side_effect = create_receipt
        with self.assertRaisesRegex(ValueError, "provisioning is creating"):
            executor.create(self.session, self.root, ["ec2-volume"], {})
        run = manifests.inventory(self.root)[0]
        self.volume["State"] = "available"
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertFalse(unresolved)
        self.assertIn("verified active", results[0])
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][0]["status"], "ACTIVE")

    def test_timestamp_precision_preserves_identity_and_retention_checks(self):
        receipt = self.handler.create(self.session, "aws-resource-test", {}, {})
        recorded_time = self.volume["CreateTime"]
        self.volume["CreateTime"] = recorded_time + timedelta(microseconds=669000)
        self.assertTrue(self.handler.matches_identity(self.session, receipt.resource_id, receipt.identity))
        retained = {key: self.volume[key] for key in ("VolumeId", "CreateTime", "AvailabilityZone")}
        retained["RecycleBinExitTime"] = datetime(2026, 12, 12, tzinfo=timezone.utc)
        self.client.list_volumes_in_recycle_bin.return_value = {"Volumes": [retained]}
        self.assertIn("record found", self.handler.recycle_bin_status(
            self.session, receipt.resource_id, receipt.identity))
        retained["CreateTime"] = recorded_time + timedelta(seconds=1)
        self.assertIn("identity unverified", self.handler.recycle_bin_status(
            self.session, receipt.resource_id, receipt.identity))
        observed, detail = self.handler.deletion_observation(
            self.session, receipt.resource_id, receipt.identity)
        self.assertFalse(observed)
        self.assertIn("identity unverified", detail)
        self.volume["CreateTime"] = recorded_time + timedelta(seconds=1)
        self.assertFalse(self.handler.matches_identity(self.session, receipt.resource_id, receipt.identity))
        self.volume["CreateTime"] = recorded_time + timedelta(microseconds=123000)
        precise = json.loads(receipt.identity)
        precise["CreateTime"] = self.volume["CreateTime"].isoformat()
        self.volume["CreateTime"] += timedelta(microseconds=1)
        self.assertFalse(self.handler.matches_identity(self.session, receipt.resource_id, json.dumps(precise)))
        precise["CreateTime"] = "2026-01-01T00:00:00"
        self.assertFalse(self.handler.matches_identity(self.session, receipt.resource_id, json.dumps(precise)))

    def test_attached_or_changed_volume_cannot_be_deleted(self):
        run = self.create_run()
        record = run["resources"][0]
        for changes in ({"Attachments": [{"InstanceId": "i-other"}]}, {"Encrypted": False},
                        {"AvailabilityZone": "us-east-1b"}):
            original = self.volume.copy()
            self.volume.update(changes)
            with self.assertRaises(ValueError):
                executor.change(self.session, self.root, run, [record], "delete")
            self.volume.clear()
            self.volume.update(original)
        self.client.delete_volume.assert_not_called()

    def test_lost_delete_response_and_not_found_are_not_confirmed(self):
        run = self.create_run()
        record = run["resources"][0]
        self.client.delete_volume.side_effect = EndpointConnectionError(endpoint_url="https://ec2.invalid")
        with self.assertRaises(EndpointConnectionError):
            executor.change(self.session, self.root, run, [record], "delete")
        self.client.describe_volumes.side_effect = ClientError(
            {"Error": {"Code": "InvalidVolume.NotFound", "Message": "missing"}}, "DescribeVolumes")
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("outcome unknown", results[0])
        self.client.list_volumes_in_recycle_bin.assert_not_called()
        self.client.describe_volumes.assert_called()
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][0]["status"], "DELETE_PENDING")

    def test_acknowledged_delete_not_found_is_unverified(self):
        run = self.create_run()
        record = run["resources"][0]
        self.client.delete_volume.side_effect = lambda **kwargs: self.volume.update(State="deleting")
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, [record], "delete")
        self.client.describe_volumes.side_effect = ClientError(
            {"Error": {"Code": "InvalidVolume.NotFound", "Message": "missing"}}, "DescribeVolumes")
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("deletion unverified", results[0])
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][0]["status"], "DELETE_PENDING")

    def test_not_found_recycle_bin_lookup_uses_full_listing_for_recovery(self):
        run = self.create_run()
        record = run["resources"][0]
        not_found = ClientError({"Error": {"Code": "InvalidVolume.NotFound", "Message": "missing"}},
                                "ListVolumesInRecycleBin")

        def list_volumes(**kwargs):
            if "VolumeIds" in kwargs:
                raise not_found
            if "NextToken" not in kwargs:
                return {"Volumes": [{"VolumeId": "vol-other"}], "NextToken": "next"}
            self.assertEqual(kwargs["NextToken"], "next")
            return {"Volumes": []}

        def delete(**kwargs):
            self.client.describe_volumes.side_effect = ClientError(
                {"Error": {"Code": "InvalidVolume.NotFound", "Message": "missing"}}, "DescribeVolumes")

        self.client.list_volumes_in_recycle_bin.side_effect = list_volumes
        self.client.delete_volume.side_effect = delete
        times = ["2026-12-09T00:00:00+00:00", "2026-12-09T00:01:00+00:00",
                 "2026-12-09T00:02:00+00:00"]
        with patch("aws_cli.executor.now", side_effect=times):
            with self.assertRaisesRegex(ValueError, "1/3"):
                executor.change(self.session, self.root, run, [record], "delete")
            results, unresolved = executor.recover(self.session, self.root, run["run_id"])
            self.assertTrue(unresolved)
            self.assertIn("2/3", results[0])
            results, unresolved = executor.recover(self.session, self.root, run["run_id"])
            self.assertTrue(unresolved)
            self.assertIn("deletion remains unverified", results[0])
        saved = manifests.load(self.root, run["run_id"])["resources"][0]
        self.assertEqual(saved["status"], "DELETION_ASSUMED")
        self.client.delete_volume.assert_called_once()

    def test_not_found_lookup_finds_retained_volume_on_later_page(self):
        receipt = self.handler.create(self.session, "aws-resource-test", {}, {})
        retained = {key: self.volume[key] for key in ("VolumeId", "CreateTime", "AvailabilityZone")}
        retained["RecycleBinExitTime"] = datetime(2026, 12, 12, tzinfo=timezone.utc)
        not_found = ClientError({"Error": {"Code": "InvalidVolume.NotFound", "Message": "missing"}},
                                "ListVolumesInRecycleBin")
        self.client.list_volumes_in_recycle_bin.side_effect = [
            not_found, {"Volumes": [{"VolumeId": "vol-other"}], "NextToken": "next"},
            {"Volumes": [retained]},
        ]
        observed, detail = self.handler.deletion_observation(
            self.session, receipt.resource_id, receipt.identity)
        self.assertFalse(observed)
        self.assertIn("Recycle Bin record found", detail)
        self.client.describe_volumes.assert_not_called()

    def test_not_found_fallback_rejects_incomplete_and_denied_listings(self):
        receipt = self.handler.create(self.session, "aws-resource-test", {}, {})
        not_found = ClientError({"Error": {"Code": "InvalidVolume.NotFound", "Message": "missing"}},
                                "ListVolumesInRecycleBin")
        denied = ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}},
                             "ListVolumesInRecycleBin")
        for responses in ([not_found, {}], [not_found, {"Volumes": [None]}],
                          [not_found, {"Volumes": [], "NextToken": "same"},
                           {"Volumes": [], "NextToken": "same"}],
                          [not_found, denied]):
            with self.subTest(responses=responses):
                self.client.list_volumes_in_recycle_bin.side_effect = responses
                with self.assertRaises((ValueError, ClientError)):
                    self.handler.deletion_observation(self.session, receipt.resource_id, receipt.identity)
        self.client.describe_volumes.assert_not_called()

    def test_recovery_reports_retention_without_marking_deleted(self):
        run = self.create_run()
        record = run["resources"][0]
        self.client.delete_volume.side_effect = lambda **kwargs: self.volume.update(State="deleting")
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, [record], "delete")
        retained = {key: self.volume[key] for key in ("VolumeId", "CreateTime", "AvailabilityZone")}
        retained["RecycleBinExitTime"] = datetime(2026, 12, 12, tzinfo=timezone.utc)
        self.client.list_volumes_in_recycle_bin.return_value = {"Volumes": [retained]}
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("Recycle Bin record found", results[0])
        self.assertIn("storage charges may continue", results[0])
        self.client.list_volumes_in_recycle_bin.assert_called_with(VolumeIds=[record["id"]])
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][0]["status"], "DELETE_PENDING")

    def test_recycle_bin_ambiguous_responses_never_confirm_deletion(self):
        receipt = self.handler.create(self.session, "aws-resource-test", {}, {})
        retained = {key: self.volume[key] for key in ("VolumeId", "CreateTime", "AvailabilityZone")}
        retained["RecycleBinExitTime"] = datetime(2026, 12, 12, tzinfo=timezone.utc)
        cases = [
            ({}, "incomplete"),
            ({"Volumes": [], "NextToken": "more"}, "incomplete"),
            ({"Volumes": [retained, retained]}, "ambiguous"),
            ({"Volumes": [{**retained, "VolumeId": "vol-other"}]}, "identity unverified"),
            ({"Volumes": [{**retained, "RecycleBinExitTime": None}]}, "expiry unverified"),
        ]
        for response, text in cases:
            with self.subTest(response=response):
                self.client.list_volumes_in_recycle_bin.return_value = response
                self.assertIn(text, self.handler.recycle_bin_status(
                    self.session, receipt.resource_id, receipt.identity))
        forged = {**json.loads(receipt.identity), "VolumeId": "vol-other"}
        self.client.list_volumes_in_recycle_bin.return_value = {
            "Volumes": [{**retained, "VolumeId": "vol-other"}],
        }
        with self.assertRaisesRegex(ValueError, "identity is invalid"):
            self.handler.recycle_bin_status(self.session, receipt.resource_id, json.dumps(forged))
        self.client.list_volumes_in_recycle_bin.return_value = {"Volumes": []}
        with self.assertRaisesRegex(ValueError, "identity is invalid"):
            self.handler.deletion_observation(self.session, receipt.resource_id, "[]")
        self.client.list_volumes_in_recycle_bin.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}},
            "ListVolumesInRecycleBin")
        with self.assertRaises(ClientError):
            self.handler.recycle_bin_status(self.session, receipt.resource_id, receipt.identity)

    def test_creation_without_timezone_preserves_id_but_rejects_identity(self):
        self.volume["CreateTime"] = datetime(2026, 1, 1)
        receipt = self.handler.create(self.session, "aws-resource-test", {}, {})
        self.assertEqual(receipt.resource_id, self.volume["VolumeId"])
        self.assertEqual(receipt.identity, "")

    def test_blocked_volume_recovery_is_read_only(self):
        run = self.create_run()
        record = run["resources"][0]
        self.client.delete_volume.side_effect = lambda **kwargs: self.volume.update(State="deleting")
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, [record], "delete")
        self.client.delete_volume.reset_mock()
        self.client.list_volumes_in_recycle_bin.reset_mock()
        with patch.dict(registry.BLOCKED, {"ec2-volume": "blocked"}):
            results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("still present", results[0])
        self.client.list_volumes_in_recycle_bin.assert_called_once_with(VolumeIds=[record["id"]])
        self.client.delete_volume.assert_not_called()
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][0]["status"], "DELETE_PENDING")

    def test_best_effort_absence_requires_three_spaced_observations(self):
        run = self.create_run()
        record = run["resources"][0]
        def delete(**kwargs):
            self.client.describe_volumes.side_effect = ClientError(
                {"Error": {"Code": "InvalidVolume.NotFound", "Message": "missing"}}, "DescribeVolumes")
        self.client.delete_volume.side_effect = delete
        times = ["2026-12-09T00:00:00+00:00", "2026-12-09T00:00:59+00:00",
                 "2026-12-09T00:01:00+00:00", "2026-12-09T00:02:00+00:00"]
        with patch("aws_cli.executor.now", side_effect=times):
            with self.assertRaisesRegex(ValueError, "1/3"):
                executor.change(self.session, self.root, run, [record], "delete")
            for expected in ("1/3", "2/3", "best-effort absence"):
                results, unresolved = executor.recover(self.session, self.root, run["run_id"])
                self.assertTrue(unresolved)
                self.assertIn(expected, results[0])
        saved = manifests.load(self.root, run["run_id"])["resources"][0]
        self.assertEqual(saved["status"], "DELETION_ASSUMED")
        self.assertNotEqual(saved["status"], "DELETED")
        self.assertEqual(saved["absence_observations"], 3)
        retained = {key: self.volume[key] for key in ("VolumeId", "CreateTime", "AvailabilityZone")}
        retained["RecycleBinExitTime"] = datetime(2026, 12, 12, tzinfo=timezone.utc)
        self.client.list_volumes_in_recycle_bin.return_value = {"Volumes": [retained]}
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("retention", results[0])
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][0]["status"], "DELETE_PENDING")

    def test_retention_or_present_volume_resets_absence_observations(self):
        run = self.create_run()
        record = run["resources"][0]
        def delete(**kwargs):
            self.volume["State"] = "deleted"
        self.client.delete_volume.side_effect = delete
        with self.assertRaisesRegex(ValueError, "1/3"):
            executor.change(self.session, self.root, run, [record], "delete")
        retained = {key: self.volume[key] for key in ("VolumeId", "CreateTime", "AvailabilityZone")}
        retained["RecycleBinExitTime"] = datetime(2026, 12, 12, tzinfo=timezone.utc)
        self.client.list_volumes_in_recycle_bin.return_value = {"Volumes": [retained]}
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("retention", results[0])
        saved = manifests.load(self.root, run["run_id"])["resources"][0]
        self.assertNotIn("absence_observations", saved)
        self.assertEqual(saved["status"], "DELETE_PENDING")

    def test_lost_create_response_is_not_retried(self):
        self.client.create_volume.side_effect = EndpointConnectionError(endpoint_url="https://ec2.invalid")
        with self.assertRaises(EndpointConnectionError):
            executor.create(self.session, self.root, ["ec2-volume"], {})
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][0]["status"], "CREATING")
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.client.create_volume.assert_called_once()

    def test_missing_receipt_identity_keeps_returned_id_for_manual_investigation(self):
        self.volume.pop("CreateTime")
        with self.assertRaisesRegex(ValueError, "without creation evidence"):
            executor.create(self.session, self.root, ["ec2-volume"], {})
        record = manifests.inventory(self.root)[0]["resources"][0]
        self.assertEqual(record["id"], self.volume["VolumeId"])
        self.assertEqual(record["status"], "UNVERIFIED")
        self.assertFalse(record["created"])

    def test_save_failure_after_create_leaves_unknown_creation(self):
        save = manifests.save
        def fail_receipt(root, manifest):
            if manifest["resources"][0]["status"] == "UNVERIFIED":
                raise OSError("storage failure")
            return save(root, manifest)
        with patch("aws_cli.executor.manifests.save", side_effect=fail_receipt):
            with self.assertRaisesRegex(OSError, "storage failure"):
                executor.create(self.session, self.root, ["ec2-volume"], {})
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][0]["status"], "CREATING")
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.client.create_volume.assert_called_once()

    def test_delete_checkpoint_failures_do_not_retry(self):
        for failing_status in ("before", "after"):
            with self.subTest(checkpoint=failing_status):
                run = self.create_run()
                record = run["resources"][0]
                save = manifests.save
                def fail_save(root, manifest):
                    item = manifest["resources"][0]
                    if item["status"] == "DELETE_PENDING" and \
                            bool(item.get("delete_acknowledged")) == (failing_status == "after"):
                        raise OSError("storage failure")
                    return save(root, manifest)
                self.client.delete_volume.reset_mock()
                with patch("aws_cli.executor.manifests.save", side_effect=fail_save):
                    with self.assertRaisesRegex(OSError, "storage failure"):
                        executor.change(self.session, self.root, run, [record], "delete")
                saved = manifests.load(self.root, run["run_id"])["resources"][0]
                if failing_status == "before":
                    self.assertEqual(saved["status"], "ACTIVE")
                    self.client.delete_volume.assert_not_called()
                else:
                    self.assertEqual(saved["status"], "DELETE_PENDING")
                    self.assertNotIn("delete_acknowledged", saved)
                    self.client.delete_volume.assert_called_once()
                    _, unresolved = executor.recover(self.session, self.root, run["run_id"])
                    self.assertTrue(unresolved)

    def test_tag_readback_and_recovery(self):
        run = self.create_run()
        record = run["resources"][0]
        with self.assertRaisesRegex(ValueError, "Tag readback"):
            executor.change(self.session, self.root, run, [record], "tag", {"purpose": "test"})
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("not verified", results[0])
        self.volume["Tags"].append({"Key": "purpose", "Value": "test"})
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertFalse(unresolved)
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][0]["status"], "ACTIVE")

    def test_ownership_change_and_denied_describe_fail_closed(self):
        run = self.create_run()
        record = run["resources"][0]
        self.volume["Tags"] = []
        with self.assertRaisesRegex(ValueError, "ownership"):
            executor.change(self.session, self.root, run, [record], "delete")
        self.client.describe_volumes.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}}, "DescribeVolumes")
        with self.assertRaises(ClientError):
            self.handler.exists(self.session, record["id"])
        self.client.delete_volume.assert_not_called()

    def test_no_valid_zone_prevents_creation(self):
        self.client.describe_availability_zones.return_value = {"AvailabilityZones": [
            {"ZoneName": "us-east-1-lax-1a", "State": "available",
             "RegionName": "us-east-1", "ZoneType": "local-zone", "OptInStatus": "opted-in"},
        ]}
        with self.assertRaisesRegex(ValueError, "No available standard Availability Zone"):
            self.handler.create(self.session, "aws-resource-test", {}, {})
        self.client.create_volume.assert_not_called()

    def test_create_request_matches_installed_botocore_model(self):
        session = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                                region_name="us-east-1")
        client = self.handler.client(session)
        with Stubber(client) as stub:
            stub.add_response("describe_availability_zones", {
                "AvailabilityZones": [{
                    "ZoneName": "us-east-1a", "RegionName": "us-east-1", "State": "available",
                    "ZoneType": "availability-zone", "OptInStatus": "opt-in-not-required",
                }],
            }, {})
            stub.add_response("create_volume", self.volume, {
                "AvailabilityZone": "us-east-1a", "Size": 1, "VolumeType": "gp3",
                "Encrypted": True, "ClientToken": "aws-resource-test", "TagSpecifications": ANY,
            })
            with patch.object(self.handler, "client", return_value=client):
                receipt = self.handler.create(session, "aws-resource-test", {"team": "test"}, {})
            self.assertEqual(receipt.resource_id, self.volume["VolumeId"])
            stub.assert_no_pending_responses()

    def test_recycle_bin_request_matches_installed_botocore_model(self):
        session = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                                region_name="us-east-1")
        client = self.handler.client(session)
        receipt = self.handler.create(self.session, "aws-resource-test", {}, {})
        retained = {key: self.volume[key] for key in ("VolumeId", "CreateTime", "AvailabilityZone")}
        retained["RecycleBinExitTime"] = datetime(2026, 12, 12, tzinfo=timezone.utc)
        with Stubber(client) as stub:
            stub.add_response("list_volumes_in_recycle_bin", {"Volumes": [retained]},
                              {"VolumeIds": [receipt.resource_id]})
            with patch.object(self.handler, "client", return_value=client):
                result = self.handler.recycle_bin_status(session, receipt.resource_id, receipt.identity)
            self.assertIn("record found", result)
            stub.assert_no_pending_responses()

    def test_recycle_bin_fallback_requests_match_installed_botocore_model(self):
        session = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                                region_name="us-east-1")
        client = self.handler.client(session)
        receipt = self.handler.create(self.session, "aws-resource-test", {}, {})
        retained = {key: self.volume[key] for key in ("VolumeId", "CreateTime", "AvailabilityZone")}
        retained["RecycleBinExitTime"] = datetime(2026, 12, 12, tzinfo=timezone.utc)
        with Stubber(client) as stub:
            stub.add_client_error("list_volumes_in_recycle_bin", service_error_code="InvalidVolume.NotFound",
                                  expected_params={"VolumeIds": [receipt.resource_id]})
            stub.add_response("list_volumes_in_recycle_bin", {"Volumes": [], "NextToken": "next"},
                              {"MaxResults": 500})
            stub.add_response("list_volumes_in_recycle_bin", {"Volumes": [retained]},
                              {"MaxResults": 500, "NextToken": "next"})
            with patch.object(self.handler, "client", return_value=client):
                result = self.handler.recycle_bin_status(session, receipt.resource_id, receipt.identity)
            self.assertIn("record found", result)
            stub.assert_no_pending_responses()


if __name__ == "__main__":
    unittest.main()
