"""Offline tests for private instance launch and child evidence."""

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import boto3
from botocore.exceptions import ClientError
from botocore.stub import ANY, Stubber

from aws_cli.handlers.ec2_instance import InstanceHandler
from aws_cli.models import Dependency


class InstanceHandlerTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        self.handler = InstanceHandler()
        self.tags = {"team": "omnitrix", "managed-by": "aws-resource-tool",
                     "created-by": "tester", "run-id": "run"}
        self.tag_list = [{"Key": key, "Value": value} for key, value in self.tags.items()]
        self.time = datetime(2026, 12, 9, tzinfo=timezone.utc)
        self.image = {
            "ImageId": "ami-test", "State": "available", "RootDeviceType": "ebs",
            "RootDeviceName": "/dev/sda1", "BlockDeviceMappings": [
                {"DeviceName": "/dev/sda1", "Ebs": {"SnapshotId": "snap-root"}},
                {"DeviceName": "/dev/sdb", "Ebs": {"SnapshotId": "snap-data"}},
            ],
        }
        self.client.describe_images.return_value = {"Images": [self.image]}
        self.deps = {"v": Dependency("vpc", "vpc-1"), "s": Dependency("subnet", "subnet-1"),
                     "g": Dependency("security-group", "sg-1")}
        self.instance = {
            "InstanceId": "i-1", "LaunchTime": self.time, "ImageId": "ami-test",
            "ClientToken": "aws-resource-test", "VpcId": "vpc-1", "SubnetId": "subnet-1",
            "State": {"Name": "running"}, "Tags": self.tag_list,
            "NetworkInterfaces": [{
                "NetworkInterfaceId": "eni-1", "VpcId": "vpc-1", "SubnetId": "subnet-1",
                "Groups": [{"GroupId": "sg-1"}], "Attachment": {"DeleteOnTermination": True},
            }],
            "BlockDeviceMappings": [
                {"DeviceName": "/dev/sda1", "Ebs": {"VolumeId": "vol-root", "DeleteOnTermination": True}},
                {"DeviceName": "/dev/sdb", "Ebs": {"VolumeId": "vol-data", "DeleteOnTermination": True}},
            ],
        }
        self.client.run_instances.return_value = {"Instances": [self.instance]}
        self.client.terminate_instances.return_value = {"TerminatingInstances": [{
            "InstanceId": "i-1", "CurrentState": {"Name": "shutting-down"},
        }]}
        self.client.describe_instances.return_value = {"Reservations": [{"Instances": [self.instance]}]}
        self.client.describe_network_interfaces.return_value = {"NetworkInterfaces": [{
            "NetworkInterfaceId": "eni-1", "VpcId": "vpc-1", "SubnetId": "subnet-1",
            "Groups": [{"GroupId": "sg-1"}],
            "Attachment": {"InstanceId": "i-1", "DeleteOnTermination": True}, "TagSet": self.tag_list,
        }]}
        self.volumes = [
            {"VolumeId": "vol-root", "SnapshotId": "snap-root", "CreateTime": self.time,
             "AvailabilityZone": "us-east-1a",
             "Attachments": [{"InstanceId": "i-1", "Device": "/dev/sda1"}], "Tags": self.tag_list},
            {"VolumeId": "vol-data", "SnapshotId": "snap-data", "CreateTime": self.time,
             "AvailabilityZone": "us-east-1a",
             "Attachments": [{"InstanceId": "i-1", "Device": "/dev/sdb"}], "Tags": self.tag_list},
        ]
        self.client.describe_volumes.return_value = {"Volumes": self.volumes}

    def receipt(self):
        image = self.handler.image(self.session, "ami-test")
        return self.handler.launch(self.session, "aws-resource-test", self.tags, self.deps, image, "t3.micro")

    def test_selects_standard_available_zone_offering_instance_type(self):
        self.client.describe_availability_zones.return_value = {"AvailabilityZones": [
            {"ZoneName": "us-east-1a", "RegionName": "us-east-1", "State": "available",
             "ZoneType": "availability-zone", "OptInStatus": "opt-in-not-required"},
            {"ZoneName": "us-east-1e", "RegionName": "us-east-1", "State": "available",
             "ZoneType": "availability-zone", "OptInStatus": "opt-in-not-required"},
        ]}
        self.client.describe_instance_type_offerings.side_effect = [
            {"InstanceTypeOfferings": [], "NextToken": "next"},
            {"InstanceTypeOfferings": [
                {"InstanceType": "t3.micro", "LocationType": "availability-zone", "Location": "us-east-1a"},
            ]},
        ]
        self.assertEqual(self.handler.availability_zone(self.session, "t3.micro"), "us-east-1a")
        self.assertEqual(self.client.describe_instance_type_offerings.call_args_list[1].kwargs["NextToken"], "next")

    def test_unavailable_or_incomplete_offerings_fail_closed(self):
        self.client.describe_availability_zones.return_value = {"AvailabilityZones": [
            {"ZoneName": "us-east-1e", "RegionName": "us-east-1", "State": "available",
             "ZoneType": "availability-zone", "OptInStatus": "opt-in-not-required"},
        ]}
        for responses in ([{"InstanceTypeOfferings": []}], [{}],
                          [{"InstanceTypeOfferings": [], "NextToken": "same"},
                           {"InstanceTypeOfferings": [], "NextToken": "same"}]):
            with self.subTest(responses=responses):
                self.client.describe_instance_type_offerings.side_effect = responses
                with self.assertRaises(ValueError):
                    self.handler.availability_zone(self.session, "t3.micro")
        self.client.run_instances.assert_not_called()

    def test_instance_offerings_request_matches_installed_botocore_model(self):
        session = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                                region_name="us-east-1")
        client = self.handler.client(session)
        with Stubber(client) as stub:
            stub.add_response("describe_availability_zones", {"AvailabilityZones": [{
                "ZoneName": "us-east-1a", "RegionName": "us-east-1", "State": "available",
                "ZoneType": "availability-zone", "OptInStatus": "opt-in-not-required",
            }]}, {})
            stub.add_response("describe_instance_type_offerings", {"InstanceTypeOfferings": [{
                "InstanceType": "t3.micro", "LocationType": "availability-zone", "Location": "us-east-1a",
            }]}, {"LocationType": "availability-zone",
                  "Filters": [{"Name": "instance-type", "Values": ["t3.micro"]}]})
            with patch.object(self.handler, "client", return_value=client):
                self.assertEqual(self.handler.availability_zone(session, "t3.micro"), "us-east-1a")
            stub.assert_no_pending_responses()

    def test_launch_uses_approved_ebs_image_and_private_network(self):
        receipt = self.receipt()
        request = self.client.run_instances.call_args.kwargs
        self.assertEqual(receipt.resource_id, "i-1")
        self.assertEqual(set(receipt.generated["volumes"]), {"vol-root", "vol-data"})
        self.assertEqual(request["ClientToken"], "aws-resource-test")
        self.assertEqual(request["NetworkInterfaces"], [{
            "DeviceIndex": 0, "SubnetId": "subnet-1", "Groups": ["sg-1"],
            "AssociatePublicIpAddress": False, "DeleteOnTermination": True,
        }])
        self.assertEqual(request["BlockDeviceMappings"], [
            {"DeviceName": "/dev/sda1", "Ebs": {"DeleteOnTermination": True}},
            {"DeviceName": "/dev/sdb", "Ebs": {"DeleteOnTermination": True}},
        ])
        self.assertEqual({tag["ResourceType"] for tag in request["TagSpecifications"]},
                         {"instance", "volume", "network-interface"})
        self.client.describe_instances.assert_not_called()
        self.client.describe_volumes.assert_not_called()

    def test_launch_request_matches_installed_botocore_model(self):
        session = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                                region_name="us-east-1")
        client = self.handler.client(session)
        image = {"image_id": "ami-test", "root": "/dev/sda1",
                 "devices": {"/dev/sda1": "snap-root", "/dev/sdb": "snap-data"}}
        with Stubber(client) as stub:
            stub.add_response("run_instances", {"Instances": [{
                "InstanceId": "i-1", "LaunchTime": self.time,
            }]}, {
                "ImageId": "ami-test", "InstanceType": "t3.micro", "MinCount": 1, "MaxCount": 1,
                "ClientToken": "aws-resource-test", "TagSpecifications": ANY,
                "NetworkInterfaces": [{
                    "DeviceIndex": 0, "SubnetId": "subnet-1", "Groups": ["sg-1"],
                    "AssociatePublicIpAddress": False, "DeleteOnTermination": True,
                }],
                "BlockDeviceMappings": [
                    {"DeviceName": "/dev/sda1", "Ebs": {"DeleteOnTermination": True}},
                    {"DeviceName": "/dev/sdb", "Ebs": {"DeleteOnTermination": True}},
                ],
            })
            with patch.object(self.handler, "client", return_value=client):
                receipt = self.handler.launch(session, "aws-resource-test", self.tags,
                                              self.deps, image, "t3.micro")
            self.assertEqual(receipt.resource_id, "i-1")
            self.assertEqual(receipt.generated["volumes"], [])
            stub.assert_no_pending_responses()

    def test_non_ebs_or_incomplete_ami_is_refused_before_launch(self):
        for changes in ({"RootDeviceType": "instance-store"}, {"State": "pending"},
                        {"BlockDeviceMappings": []}, {"ImageId": "ami-other"}):
            with self.subTest(changes=changes):
                original = self.image.copy()
                self.image.update(changes)
                with self.assertRaises(ValueError):
                    self.handler.image(self.session, "ami-test")
                self.image.clear()
                self.image.update(original)
        self.client.run_instances.assert_not_called()

    def test_generated_ids_checkpoint_before_child_reads(self):
        receipt = self.receipt()
        calls = []
        def checkpoint(children):
            self.client.describe_network_interfaces.assert_not_called()
            self.client.describe_volumes.assert_not_called()
            calls.append(children)
        result = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                       receipt.generated, checkpoint)
        self.assertEqual(calls, [{"network_interfaces": ["eni-1"], "volumes": ["vol-root", "vol-data"],
                                  "status": "UNVERIFIED"}])
        self.assertTrue(result["volumes"]["/dev/sda1"]["delete_on_termination"])
        self.assertTrue(result["network_interface_delete_on_termination"])
        self.assertEqual(result["volumes"]["/dev/sdb"]["snapshot_id"], "snap-data")

    def test_checkpoint_failure_prevents_followup_reads(self):
        receipt = self.receipt()
        def fail(_):
            raise OSError("checkpoint failed")
        with self.assertRaisesRegex(OSError, "checkpoint failed"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  receipt.generated, fail)
        self.client.describe_network_interfaces.assert_not_called()
        self.client.describe_volumes.assert_not_called()

    def test_missing_launch_child_evidence_is_not_adopted(self):
        receipt = self.receipt()
        checkpoint = Mock()
        with self.assertRaisesRegex(ValueError, "RunInstances receipt"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  {"network_interfaces": [], "volumes": []}, checkpoint)
        self.assertEqual(checkpoint.call_args.args[0]["status"], "UNVERIFIED")
        self.client.describe_volumes.assert_not_called()

    def test_explicit_best_effort_child_evidence_requires_identity_and_creation_time(self):
        receipt = self.receipt()
        missing = {"network_interfaces": [], "volumes": []}
        result = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                       missing, Mock(), allow_missing_receipt=True)
        self.assertTrue(result["missing_receipt_evidence"])
        self.volumes[0]["CreateTime"] = self.time - timedelta(minutes=16)
        with self.assertRaisesRegex(ValueError, "creation time"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  missing, Mock(), allow_missing_receipt=True)
        self.volumes[0]["CreateTime"] = self.time
        self.volumes[0]["Tags"] = []
        with self.assertRaisesRegex(ValueError, "ownership"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  missing, Mock(), allow_missing_receipt=True)

    def test_best_effort_rejects_receipt_mismatch_and_changed_children(self):
        receipt = self.receipt()
        with self.assertRaisesRegex(ValueError, "RunInstances receipt"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  {"network_interfaces": ["eni-other"], "volumes": []},
                                  Mock(), allow_missing_receipt=True)
        missing = {"network_interfaces": [], "volumes": []}
        expected = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                         missing, Mock(), allow_missing_receipt=True)
        self.instance["BlockDeviceMappings"][0]["Ebs"]["VolumeId"] = "vol-other"
        with self.assertRaises(ValueError):
            self.handler.terminate(self.session, receipt.resource_id, receipt.identity, self.tags,
                                   missing, expected, Mock(), allow_missing_receipt=True)
        self.client.terminate_instances.assert_not_called()

    def test_best_effort_rejects_invalid_creation_identity(self):
        receipt = self.receipt()
        with self.assertRaisesRegex(ValueError, "creation identity"):
            self.handler.discover(self.session, receipt.resource_id, "[]", self.tags,
                                  receipt.generated, Mock(), allow_missing_receipt=True)

    def test_discovery_fails_closed_after_recording_known_ids(self):
        receipt = self.receipt()
        self.volumes[1]["Tags"] = []
        checkpoint = Mock()
        with self.assertRaisesRegex(ValueError, "ownership"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  receipt.generated, checkpoint)
        checkpoint.assert_called_once()
        self.assertIn("vol-data", checkpoint.call_args.args[0]["volumes"])

    def test_child_tag_and_snapshot_mismatches_fail_closed(self):
        receipt = self.receipt()
        observed_interface = self.client.describe_network_interfaces.return_value["NetworkInterfaces"][0]
        observed_interface["TagSet"] = []
        with self.assertRaisesRegex(ValueError, "interface ownership"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  receipt.generated, Mock())
        observed_interface["TagSet"] = self.tag_list
        self.volumes[0]["SnapshotId"] = "snap-other"
        with self.assertRaisesRegex(ValueError, "volume identity"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  receipt.generated, Mock())

    def test_termination_rejects_untracked_or_changed_children(self):
        receipt = self.receipt()
        expected = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                         receipt.generated, Mock())
        self.instance["BlockDeviceMappings"].append({
            "DeviceName": "/dev/sdc", "Ebs": {"VolumeId": "vol-untracked", "DeleteOnTermination": True},
        })
        checkpoint = Mock()
        with self.assertRaisesRegex(ValueError, "RunInstances receipt"):
            self.handler.terminate(self.session, receipt.resource_id, receipt.identity, self.tags,
                                   receipt.generated, expected, checkpoint)
        self.assertIn("vol-untracked", checkpoint.call_args.args[0]["volumes"])
        self.client.terminate_instances.assert_not_called()

    def test_termination_checks_recorded_evidence_then_requests_once(self):
        receipt = self.receipt()
        expected = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                         receipt.generated, Mock())
        self.handler.terminate(self.session, receipt.resource_id, receipt.identity, self.tags,
                               receipt.generated, expected, Mock())
        self.client.terminate_instances.assert_called_once_with(InstanceIds=["i-1"])

    def test_incomplete_termination_receipt_is_not_acknowledged(self):
        receipt = self.receipt()
        expected = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                         receipt.generated, Mock())
        self.client.terminate_instances.return_value = {"TerminatingInstances": []}
        with self.assertRaisesRegex(ValueError, "response is unverified"):
            self.handler.terminate(self.session, receipt.resource_id, receipt.identity, self.tags,
                                   receipt.generated, expected, Mock())
        self.client.terminate_instances.assert_called_once_with(InstanceIds=["i-1"])

    def test_termination_response_matches_installed_botocore_model(self):
        session = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                                region_name="us-east-1")
        client = self.handler.client(session)
        expected = {"network_interfaces": ["eni-1"], "volumes": {},
                    "network_interface_delete_on_termination": True, "missing_receipt_evidence": False}
        with Stubber(client) as stub:
            stub.add_response("terminate_instances", {"TerminatingInstances": [{
                "InstanceId": "i-1", "CurrentState": {"Name": "shutting-down"},
            }]}, {"InstanceIds": ["i-1"]})
            with patch.object(self.handler, "client", return_value=client), \
                    patch.object(self.handler, "discover", return_value=expected):
                self.handler.terminate(session, "i-1", "identity", {}, {}, expected, Mock())
            stub.assert_no_pending_responses()

    def test_termination_observation_stays_unverified_and_checks_recycle_bin(self):
        receipt = self.receipt()
        children = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                         receipt.generated, Mock())
        self.instance["State"] = {"Name": "terminated"}
        self.instance.pop("VpcId")
        self.instance.pop("SubnetId")
        self.client.describe_network_interfaces.return_value = {"NetworkInterfaces": []}
        self.client.list_volumes_in_recycle_bin.return_value = {"Volumes": []}
        self.client.describe_volumes.side_effect = ClientError(
            {"Error": {"Code": "InvalidVolume.NotFound", "Message": "missing"}}, "DescribeVolumes")
        absent, detail = self.handler.deletion_observation(
            self.session, receipt.resource_id, receipt.identity, children)
        self.assertTrue(absent)
        self.assertIn("unverified", detail)
        self.assertEqual(self.client.list_volumes_in_recycle_bin.call_count, 2)

    def test_termination_observation_still_checks_identity_when_network_fields_missing(self):
        receipt = self.receipt()
        children = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                         receipt.generated, Mock())
        self.client.describe_network_interfaces.reset_mock()
        self.instance.pop("VpcId")
        self.instance.pop("SubnetId")
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.handler.deletion_observation(self.session, receipt.resource_id, receipt.identity, children)
        self.instance["State"] = {"Name": "terminated"}
        for field in ("ImageId", "ClientToken"):
            original = self.instance.pop(field)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "identity changed"):
                self.handler.deletion_observation(self.session, receipt.resource_id, receipt.identity, children)
            self.instance[field] = original
        self.instance["VpcId"] = "vpc-other"
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.handler.deletion_observation(self.session, receipt.resource_id, receipt.identity, children)
        self.client.describe_network_interfaces.assert_not_called()

    def test_termination_observation_rejects_pending_and_retained_children(self):
        receipt = self.receipt()
        children = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                         receipt.generated, Mock())
        absent, detail = self.handler.deletion_observation(
            self.session, receipt.resource_id, receipt.identity, children)
        self.assertFalse(absent)
        self.assertIn("termination not verified", detail)
        self.instance["State"] = {"Name": "terminated"}
        self.client.describe_network_interfaces.return_value = {"NetworkInterfaces": []}
        self.client.list_volumes_in_recycle_bin.return_value = {"Volumes": [{
            "VolumeId": "vol-root", "CreateTime": self.time, "AvailabilityZone": "us-east-1a",
            "RecycleBinExitTime": self.time + timedelta(days=1),
        }]}
        absent, detail = self.handler.deletion_observation(
            self.session, receipt.resource_id, receipt.identity, children)
        self.assertFalse(absent)
        self.assertIn("Recycle Bin", detail)

    def test_termination_observation_fails_closed_for_missing_evidence_and_access_denial(self):
        receipt = self.receipt()
        children = self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                         receipt.generated, Mock())
        self.instance["State"] = {"Name": "terminated"}
        invalid = {**children, "network_interfaces": []}
        with self.assertRaisesRegex(ValueError, "evidence is incomplete"):
            self.handler.deletion_observation(self.session, receipt.resource_id, receipt.identity, invalid)
        self.client.describe_network_interfaces.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}},
            "DescribeNetworkInterfaces")
        with self.assertRaises(ClientError):
            self.handler.deletion_observation(self.session, receipt.resource_id, receipt.identity, children)
        self.client.list_volumes_in_recycle_bin.assert_not_called()

    def test_unsafe_network_and_delete_on_termination_are_refused(self):
        receipt = self.receipt()
        interface = self.instance["NetworkInterfaces"][0]
        interface["Association"] = {"PublicIp": "192.0.2.1"}
        with self.assertRaisesRegex(ValueError, "not private"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  receipt.generated, Mock())
        interface.pop("Association")
        self.instance["BlockDeviceMappings"][0]["Ebs"]["DeleteOnTermination"] = False
        with self.assertRaisesRegex(ValueError, "delete-on-termination"):
            self.handler.discover(self.session, receipt.resource_id, receipt.identity, self.tags,
                                  receipt.generated, Mock())


if __name__ == "__main__":
    unittest.main()
