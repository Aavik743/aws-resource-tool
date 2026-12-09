"""Offline tests for tracked Elastic IP allocations."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import Stubber

from aws_cli import executor, manifests
from aws_cli.handlers.eip import ElasticIPHandler


class ElasticIPTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        self.handler = ElasticIPHandler()
        self.address = {
            "AllocationId": "eipalloc-0123456789abcdef0",
            "PublicIp": "192.0.2.1",
            "Domain": "vpc",
            "Tags": [],
        }
        self.client.allocate_address.return_value = dict(self.address)
        self.client.describe_addresses.return_value = {"Addresses": [self.address]}

    def test_api_receipt_tags_identity_and_association_guard(self):
        receipt = self.handler.create(self.session, "aws-resource-test", {"team": "omnitrix"}, {})
        self.assertEqual(receipt.resource_id, self.address["AllocationId"])
        self.client.allocate_address.assert_called_once_with(
            Domain="vpc",
            TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": [
                {"Key": "Name", "Value": "aws-resource-test"},
                {"Key": "team", "Value": "omnitrix"},
            ]}],
        )
        self.assertTrue(self.handler.matches_identity(self.session, receipt.resource_id, receipt.identity))
        self.address["PublicIp"] = "192.0.2.2"
        self.assertFalse(self.handler.matches_identity(self.session, receipt.resource_id, receipt.identity))
        self.address["PublicIp"] = "192.0.2.1"
        self.handler.update_tags(self.session, receipt.resource_id, {"purpose": "test"})
        self.client.create_tags.assert_called_once_with(
            Resources=[receipt.resource_id], Tags=[{"Key": "purpose", "Value": "test"}]
        )
        self.address["Tags"] = [{"Key": "purpose", "Value": "test"}]
        self.assertEqual(self.handler.read_tags(self.session, receipt.resource_id), {"purpose": "test"})
        self.address["AssociationId"] = "eipassoc-01"
        with self.assertRaisesRegex(ValueError, "associated"):
            self.handler.delete(self.session, receipt.resource_id)
        self.client.release_address.assert_not_called()
        del self.address["AssociationId"]
        self.handler.delete(self.session, receipt.resource_id)
        self.client.release_address.assert_called_once_with(AllocationId=receipt.resource_id)
        self.assertEqual(self.session.client.call_args.kwargs["config"].retries["total_max_attempts"], 1)

    def test_missing_creation_evidence_preserves_returned_allocation_id(self):
        self.client.allocate_address.return_value = {"AllocationId": self.address["AllocationId"]}
        receipt = self.handler.create(self.session, "aws-resource-test", {}, {})
        self.assertEqual(receipt.resource_id, self.address["AllocationId"])
        self.assertEqual(receipt.identity, "")

    def test_allocate_request_conforms_to_ec2_service_model(self):
        client = boto3.Session(
            aws_access_key_id="test", aws_secret_access_key="test", region_name="us-east-1"
        ).client("ec2", config=Config(retries={"total_max_attempts": 1}))
        session = Mock()
        session.client.return_value = client
        with Stubber(client) as stub:
            stub.add_response("allocate_address", {
                "AllocationId": self.address["AllocationId"],
                "PublicIp": self.address["PublicIp"], "Domain": "vpc",
            }, {
                "Domain": "vpc", "TagSpecifications": [{
                    "ResourceType": "elastic-ip",
                    "Tags": [{"Key": "Name", "Value": "aws-resource-test"}],
                }],
            })
            self.assertEqual(
                self.handler.create(session, "aws-resource-test", {}, {}).resource_id,
                self.address["AllocationId"],
            )
            stub.assert_no_pending_responses()

    def test_access_denied_is_not_absence(self):
        self.client.describe_addresses.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}}, "DescribeAddresses"
        )
        with self.assertRaises(ClientError):
            self.handler.exists(self.session, self.address["AllocationId"])

    def test_tracked_lifecycle_and_release_acknowledgement(self):
        state = {"address": dict(self.address)}
        def allocate(**kwargs):
            state["address"]["Tags"] = kwargs["TagSpecifications"][0]["Tags"]
            return dict(state["address"])
        def describe(**kwargs):
            return {"Addresses": [state["address"]] if state["address"] else []}
        def add_tags(**kwargs):
            state["address"]["Tags"].extend(kwargs["Tags"])
        def release(**kwargs):
            state["address"] = None
        self.client.allocate_address.side_effect = allocate
        self.client.describe_addresses.side_effect = describe
        self.client.create_tags.side_effect = add_tags
        self.client.release_address.side_effect = release
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}):
            root = Path(directory)
            run_id = executor.create(self.session, root, ["eip"], {})
            manifest = manifests.load(root, run_id)
            self.assertEqual(manifest["resources"][0]["status"], "ACTIVE")
            executor.change(self.session, root, manifest, manifest["resources"], "tag", {"purpose": "test"})
            manifest = manifests.load(root, run_id)
            executor.change(self.session, root, manifest, manifest["resources"], "delete")
            item = manifests.load(root, run_id)["resources"][0]
            self.assertTrue(item["delete_acknowledged"])
            self.assertEqual(item["status"], "DELETED")

    def test_uncertain_release_remains_pending_and_is_not_retried(self):
        def allocate(**kwargs):
            self.address["Tags"] = kwargs["TagSpecifications"][0]["Tags"]
            return dict(self.address)
        self.client.allocate_address.side_effect = allocate
        self.client.release_address.side_effect = EndpointConnectionError(endpoint_url="https://ec2.test")
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}):
            root = Path(directory)
            run_id = executor.create(self.session, root, ["eip"], {})
            manifest = manifests.load(root, run_id)
            with self.assertRaises(EndpointConnectionError):
                executor.change(self.session, root, manifest, manifest["resources"], "delete")
            self.client.describe_addresses.return_value = {"Addresses": []}
            results, unresolved = executor.recover(self.session, root, run_id)
            self.assertTrue(unresolved)
            self.assertIn("outcome unknown", results[0])
            self.assertEqual(manifests.load(root, run_id)["resources"][0]["status"], "DELETE_PENDING")
            self.client.release_address.assert_called_once()

    def test_acknowledged_release_remains_pending_until_readback(self):
        def allocate(**kwargs):
            self.address["Tags"] = kwargs["TagSpecifications"][0]["Tags"]
            return dict(self.address)
        self.client.allocate_address.side_effect = allocate
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}):
            root = Path(directory)
            run_id = executor.create(self.session, root, ["eip"], {})
            manifest = manifests.load(root, run_id)
            with self.assertRaisesRegex(ValueError, "pending"):
                executor.change(self.session, root, manifest, manifest["resources"], "delete")
            item = manifests.load(root, run_id)["resources"][0]
            self.assertTrue(item["delete_acknowledged"])
            self.assertEqual(item["status"], "DELETE_PENDING")
            self.client.describe_addresses.return_value = {"Addresses": []}
            self.assertFalse(executor.recover(self.session, root, run_id)[1])
            self.assertEqual(manifests.load(root, run_id)["resources"][0]["status"], "DELETED")
            self.client.release_address.assert_called_once()

    def test_changed_ownership_prevents_release(self):
        def allocate(**kwargs):
            self.address["Tags"] = kwargs["TagSpecifications"][0]["Tags"]
            return dict(self.address)
        self.client.allocate_address.side_effect = allocate
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}):
            root = Path(directory)
            run_id = executor.create(self.session, root, ["eip"], {})
            manifest = manifests.load(root, run_id)
            self.address["Tags"] = [tag for tag in self.address["Tags"] if tag["Key"] != "run-id"]
            with self.assertRaisesRegex(ValueError, "ownership"):
                executor.change(self.session, root, manifest, manifest["resources"], "delete")
            self.client.release_address.assert_not_called()
            self.assertEqual(manifests.load(root, run_id)["resources"][0]["status"], "ACTIVE")

    def test_ambiguous_allocation_is_not_retried(self):
        self.client.allocate_address.side_effect = EndpointConnectionError(endpoint_url="https://ec2.test")
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}):
            root = Path(directory)
            with self.assertRaises(EndpointConnectionError):
                executor.create(self.session, root, ["eip"], {})
            item = manifests.inventory(root)[0]["resources"][0]
            self.assertEqual(item["status"], "CREATING")
            self.assertIsNone(item["id"])
            self.client.allocate_address.assert_called_once()


if __name__ == "__main__":
    unittest.main()
