"""Offline tests for disposable IAM policies."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import Stubber

from aws_cli import executor, manifests
from aws_cli.handlers.iam_policy import IAMPolicyHandler
from aws_cli.safety import AccountError


NAME = "aws-resource-12345678-1234-4234-8234-123456789abc"
ARN = f"arn:aws:iam::325880643273:policy/{NAME}"
POLICY_ID = "ANPA1234567890123456"


class IAMPolicyTests(unittest.TestCase):
    def setUp(self):
        self.handler = IAMPolicyHandler()
        self.session = Mock(region_name="us-east-1")
        self.session.get_partition_for_region.return_value = "aws"
        self.client = Mock()
        self.session.client.return_value = self.client
        self.policy = {"Arn": ARN, "PolicyId": POLICY_ID, "AttachmentCount": 0,
                       "PermissionsBoundaryUsageCount": 0}

    def test_api_shapes_identity_tag_pagination_and_delete(self):
        boto = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name="us-east-1")
        client = boto.client("iam", config=Config(retries={"total_max_attempts": 1}))
        self.session.client.return_value = client
        document = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Deny", "Action": "iam:ListAccountAliases", "Resource": "*"}]}
        with Stubber(client) as stub:
            stub.add_response("create_policy", {"Policy": self.policy}, {
                "PolicyName": NAME, "PolicyDocument": json.dumps(document),
                "Tags": [{"Key": "team", "Value": "omnitrix"}]})
            receipt = self.handler.create(self.session, NAME, {"team": "omnitrix"}, {})
            self.assertEqual((receipt.resource_id, receipt.identity), (ARN, POLICY_ID))
            stub.add_response("get_policy", {"Policy": self.policy}, {"PolicyArn": ARN})
            self.assertTrue(self.handler.matches_identity(self.session, ARN, POLICY_ID))
            stub.add_response("get_policy", {"Policy": {**self.policy, "PolicyId": "replacement-id-12345"}},
                              {"PolicyArn": ARN})
            self.assertFalse(self.handler.matches_identity(self.session, ARN, POLICY_ID))
            stub.add_response("list_policy_tags", {"Tags": [{"Key": "a", "Value": "1"}],
                                                    "IsTruncated": True, "Marker": "next"},
                              {"PolicyArn": ARN})
            stub.add_response("list_policy_tags", {"Tags": [{"Key": "b", "Value": "2"}],
                                                    "IsTruncated": False},
                              {"PolicyArn": ARN, "Marker": "next"})
            self.assertEqual(self.handler.read_tags(self.session, ARN), {"a": "1", "b": "2"})
            stub.add_response("tag_policy", {}, {"PolicyArn": ARN, "Tags": [{"Key": "x", "Value": "y"}]})
            self.handler.update_tags(self.session, ARN, {"x": "y"})
            stub.add_response("untag_policy", {}, {"PolicyArn": ARN, "TagKeys": ["x"]})
            self.handler.update_tags(self.session, ARN, {"x": None})
            stub.add_response("get_policy", {"Policy": self.policy}, {"PolicyArn": ARN})
            stub.add_response("list_policy_versions", {"Versions": [{"VersionId": "v1",
                                                                      "IsDefaultVersion": True}]},
                              {"PolicyArn": ARN})
            stub.add_response("delete_policy", {}, {"PolicyArn": ARN})
            self.handler.delete(self.session, ARN)
            stub.add_client_error("get_policy", service_error_code="NoSuchEntity",
                                  expected_params={"PolicyArn": ARN})
            with self.assertRaisesRegex(ValueError, "absence cannot be confirmed"):
                self.handler.exists(self.session, ARN)
            stub.assert_no_pending_responses()

    def test_delete_refuses_attachments_boundaries_and_extra_versions(self):
        for field in ("AttachmentCount", "PermissionsBoundaryUsageCount"):
            self.client.get_policy.return_value = {"Policy": {**self.policy, field: 1}}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "refusing deletion"):
                self.handler.delete(self.session, ARN)
        self.client.get_policy.return_value = {"Policy": self.policy}
        self.client.list_policy_versions.return_value = {"Versions": [
            {"VersionId": "v1", "IsDefaultVersion": True}, {"VersionId": "v2", "IsDefaultVersion": False}]}
        with self.assertRaisesRegex(ValueError, "versions"):
            self.handler.delete(self.session, ARN)
        self.client.delete_policy.assert_not_called()

    def test_account_rechecked_between_tag_requests(self):
        with patch("aws_cli.handlers.iam_policy.caller_identity", return_value={"Account": "000000000000"}):
            with self.assertRaises(AccountError):
                self.handler.update_tags(self.session, ARN, {"old": None, "new": "value"})
        self.client.untag_policy.assert_called_once()
        self.client.tag_policy.assert_not_called()

    def test_create_collision_and_invalid_receipt_are_not_adopted(self):
        self.client.create_policy.side_effect = ClientError(
            {"Error": {"Code": "EntityAlreadyExists"}}, "CreatePolicy")
        with self.assertRaises(ClientError):
            self.handler.create(self.session, NAME, {}, {})
        self.client.create_policy.assert_called_once()
        self.client.create_policy.side_effect = None
        self.client.create_policy.return_value = {"Policy": {"Arn": ARN}}
        self.assertEqual(self.handler.create(self.session, NAME, {}, {}).identity, "")
        self.client.create_policy.return_value = {"Policy": {"Arn": ARN + "-other", "PolicyId": POLICY_ID}}
        self.assertEqual(self.handler.create(self.session, NAME, {}, {}).identity, "")
        self.client.tag_policy.assert_not_called()

    def test_invalid_scope_and_unconfirmed_read_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "account and partition"):
            self.handler.exists(self.session, ARN.replace("325880643273", "000000000000"))
        self.client.get_policy.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied"}}, "GetPolicy")
        with self.assertRaises(ClientError):
            self.handler.exists(self.session, ARN)

    def test_engine_checkpoints_and_pending_delete(self):
        state = {"tags": {}, "deleted": False, "arn": ""}

        def create(**kwargs):
            state["arn"] = f"arn:aws:iam::325880643273:policy/{kwargs['PolicyName']}"
            state["tags"] = {tag["Key"]: tag["Value"] for tag in kwargs["Tags"]}
            return {"Policy": {**self.policy, "Arn": state["arn"]}}

        def get_policy(**kwargs):
            if state["deleted"]:
                raise ClientError({"Error": {"Code": "NoSuchEntity"}}, "GetPolicy")
            return {"Policy": {**self.policy, "Arn": state["arn"]}}

        self.client.create_policy.side_effect = create
        self.client.get_policy.side_effect = get_policy
        self.client.list_policy_tags.side_effect = lambda **kwargs: {
            "Tags": [{"Key": k, "Value": v} for k, v in state["tags"].items()]}
        self.client.list_policy_versions.return_value = {"Versions": [{"IsDefaultVersion": True}]}
        self.client.tag_policy.side_effect = lambda **kwargs: state["tags"].update(
            {tag["Key"]: tag["Value"] for tag in kwargs["Tags"]})
        self.client.delete_policy.side_effect = lambda **kwargs: state.update(deleted=True)
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}):
            root = Path(directory)
            run_id = executor.create(self.session, root, ["iam-policy"], {})
            run = manifests.load(root, run_id)
            self.assertEqual(run["resources"][0]["creation_identity"], POLICY_ID)
            executor.change(self.session, root, run, run["resources"], "tag", {"purpose": "test"})
            self.assertEqual(state["tags"]["purpose"], "test")
            run = manifests.load(root, run_id)
            with self.assertRaisesRegex(ValueError, "absence cannot be confirmed"):
                executor.change(self.session, root, run, run["resources"], "delete")
            resource = manifests.load(root, run_id)["resources"][0]
            self.assertEqual(resource["status"], "DELETE_PENDING")
            self.assertTrue(resource["delete_acknowledged"])

    def test_ambiguous_creation_is_not_retried(self):
        self.client.create_policy.side_effect = EndpointConnectionError(endpoint_url="https://example.invalid")
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}):
            root = Path(directory)
            with self.assertRaises(EndpointConnectionError):
                executor.create(self.session, root, ["iam-policy"], {})
            run = manifests.inventory(root)[0]
            self.assertEqual(run["resources"][0]["status"], "CREATING")
            results, unresolved = executor.recover(self.session, root, run["run_id"])
            self.assertTrue(unresolved)
            self.assertIn("uncertain creation", results[0])
            self.client.create_policy.assert_called_once()


if __name__ == "__main__":
    unittest.main()
