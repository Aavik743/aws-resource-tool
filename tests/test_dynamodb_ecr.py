"""Offline tests for DynamoDB and ECR lifecycle safeguards."""

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from aws_cli import executor, manifests
from aws_cli.handlers.dynamodb import DynamoDBHandler
from aws_cli.handlers.ecr import ECRHandler


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.boto = boto3.Session(
            aws_access_key_id="test", aws_secret_access_key="test", region_name="us-east-1"
        )
        self.session = Mock(region_name="us-east-1")
        self.tags = {"team": "omnitrix", "run-id": "run"}
        self.tag_list = [{"Key": key, "Value": value} for key, value in sorted(self.tags.items())]

    def client(self, service):
        client = self.boto.client(service, config=Config(retries={"total_max_attempts": 1}))
        stubber = Stubber(client)
        stubber.activate()
        self.addCleanup(stubber.deactivate)
        self.session.client.return_value = client
        return stubber

    def test_dynamodb_receipt_identity_tags_and_unconfirmed_absence(self):
        stub = self.client("dynamodb")
        handler = DynamoDBHandler()
        arn = "arn:aws:dynamodb:us-east-1:325880643273:table/aws-resource-test"
        table = {"TableName": "aws-resource-test", "TableArn": arn,
                 "TableId": "generation-one", "TableStatus": "ACTIVE"}
        stub.add_response("create_table", {"TableDescription": table}, {
            "TableName": "aws-resource-test",
            "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST", "Tags": self.tag_list,
        })
        receipt = handler.create(self.session, "aws-resource-test", self.tags, {})
        self.assertEqual((receipt.resource_id, receipt.identity), (arn, "generation-one"))
        stub.add_response("describe_table", {"Table": table}, {"TableName": arn})
        self.assertTrue(handler.matches_identity(self.session, arn, receipt.identity))
        stub.add_response("describe_table", {"Table": {**table, "TableId": "replacement"}},
                          {"TableName": arn})
        self.assertFalse(handler.matches_identity(self.session, arn, receipt.identity))
        stub.add_response("list_tags_of_resource", {"Tags": self.tag_list[:1], "NextToken": "next"},
                          {"ResourceArn": arn})
        stub.add_response("list_tags_of_resource", {"Tags": self.tag_list[1:]},
                          {"ResourceArn": arn, "NextToken": "next"})
        self.assertEqual(handler.read_tags(self.session, arn), self.tags)
        stub.add_response("untag_resource", {}, {"ResourceArn": arn, "TagKeys": ["old"]})
        stub.add_response("tag_resource", {}, {
            "ResourceArn": arn, "Tags": [{"Key": "purpose", "Value": "test"}]
        })
        handler.update_tags(self.session, arn, {"old": None, "purpose": "test"})
        stub.add_response("delete_table", {"TableDescription": table}, {"TableName": arn})
        handler.delete(self.session, arn)
        stub.add_client_error("describe_table", service_error_code="ResourceNotFoundException",
                              expected_params={"TableName": arn})
        with self.assertRaisesRegex(ValueError, "absence is not confirmed"):
            handler.exists(self.session, arn)
        with self.assertRaisesRegex(ValueError, "account and region"):
            handler.exists(self.session, arn.replace("325880643273", "000000000000"))
        stub.assert_no_pending_responses()

    def test_ecr_timestamp_tags_and_non_force_delete(self):
        stub = self.client("ecr")
        handler = ECRHandler()
        arn = "arn:aws:ecr:us-east-1:325880643273:repository/aws-resource-test"
        created = datetime(2026, 1, 1, tzinfo=timezone.utc)
        repository = {"repositoryArn": arn, "repositoryName": "aws-resource-test",
                      "registryId": "325880643273", "createdAt": created}
        stub.add_response("create_repository", {"repository": repository},
                          {"repositoryName": "aws-resource-test", "tags": self.tag_list})
        receipt = handler.create(self.session, "aws-resource-test", self.tags, {})
        self.assertEqual(receipt.identity, created.isoformat())
        params = {"registryId": "325880643273", "repositoryNames": ["aws-resource-test"]}
        stub.add_response("describe_repositories", {"repositories": [repository]}, params)
        self.assertTrue(handler.matches_identity(self.session, arn, receipt.identity))
        stub.add_response("describe_repositories", {"repositories": [repository]}, params)
        self.assertFalse(handler.matches_identity(self.session, arn, "different"))
        stub.add_response("list_tags_for_resource", {"tags": self.tag_list}, {"resourceArn": arn})
        self.assertEqual(handler.read_tags(self.session, arn), self.tags)
        stub.add_response("untag_resource", {}, {"resourceArn": arn, "tagKeys": ["old"]})
        stub.add_response("tag_resource", {}, {
            "resourceArn": arn, "tags": [{"Key": "purpose", "Value": "test"}]
        })
        handler.update_tags(self.session, arn, {"old": None, "purpose": "test"})
        stub.add_response("delete_repository", {"repository": repository}, {
            "registryId": "325880643273", "repositoryName": "aws-resource-test", "force": False
        })
        handler.delete(self.session, arn)
        stub.add_client_error("describe_repositories", service_error_code="RepositoryNotFoundException",
                              expected_params=params)
        self.assertFalse(handler.exists(self.session, arn))
        stub.assert_no_pending_responses()

    def test_ecr_missing_timestamp_is_saved_as_unverified_receipt(self):
        stub = self.client("ecr")
        arn = "arn:aws:ecr:us-east-1:325880643273:repository/aws-resource-test"
        stub.add_response("create_repository", {"repository": {"repositoryArn": arn}}, {
            "repositoryName": "aws-resource-test", "tags": self.tag_list
        })
        receipt = ECRHandler().create(self.session, "aws-resource-test", self.tags, {})
        self.assertEqual((receipt.resource_id, receipt.identity), (arn, ""))
        stub.assert_no_pending_responses()

    def test_unacknowledged_deletion_stays_pending(self):
        handler = Mock()
        handler.exists.return_value = False
        identity = {"Account": "325880643273", "Arn": "test"}
        resource = {"key": "key", "id": "id", "type": "ecr", "status": "DELETE_PENDING",
                    "dependencies": [], "created": True, "creation_identity": "timestamp",
                    "delete_verified": True}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = {"run_id": "c0fd8a8d-9095-4ebe-9dbb-f331eddbf8bb", "account": identity["Account"],
                   "region": "us-east-1", "resources": [resource]}
            manifests.save(root, run)
            with patch("aws_cli.executor.guard", return_value=identity), \
                    patch("aws_cli.executor.handler_for", return_value=handler):
                results, unresolved = executor.recover(self.session, root, run["run_id"])
            self.assertTrue(unresolved)
            self.assertIn("outcome unknown", results[0])
            handler.exists.assert_not_called()
            self.assertEqual(manifests.load(root, run["run_id"])["resources"][0]["status"],
                             "DELETE_PENDING")

    def test_ecr_engine_creates_tags_and_deletes_tracked_resource(self):
        state = {"tags": {}, "deleted": False}
        repository = {"createdAt": datetime(2026, 1, 1, tzinfo=timezone.utc)}
        client = Mock()

        def create_repository(**kwargs):
            repository["repositoryArn"] = (
                "arn:aws:ecr:us-east-1:325880643273:repository/" + kwargs["repositoryName"]
            )
            state["tags"] = {tag["Key"]: tag["Value"] for tag in kwargs["tags"]}
            return {"repository": repository}

        def describe_repositories(**kwargs):
            if state["deleted"]:
                raise ClientError({"Error": {"Code": "RepositoryNotFoundException"}},
                                  "DescribeRepositories")
            return {"repositories": [repository]}

        def tag_resource(**kwargs):
            state["tags"].update({tag["Key"]: tag["Value"] for tag in kwargs["tags"]})

        def delete_repository(**kwargs):
            self.assertFalse(kwargs["force"])
            state["deleted"] = True
            return {"repository": repository}

        client.create_repository.side_effect = create_repository
        client.describe_repositories.side_effect = describe_repositories
        client.list_tags_for_resource.side_effect = lambda **kwargs: {
            "tags": [{"Key": key, "Value": value} for key, value in state["tags"].items()]
        }
        client.tag_resource.side_effect = tag_resource
        client.delete_repository.side_effect = delete_repository
        self.session.client.return_value = client
        identity = {"Account": "325880643273", "Arn": "test"}
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value=identity):
            root = Path(directory)
            run_id = executor.create(self.session, root, ["ecr"], {})
            run = manifests.load(root, run_id)
            executor.change(self.session, root, run, run["resources"], "tag", {"purpose": "test"})
            self.assertEqual(state["tags"]["purpose"], "test")
            run = manifests.load(root, run_id)
            executor.change(self.session, root, run, run["resources"], "delete")
            self.assertEqual(manifests.load(root, run_id)["resources"][0]["status"], "DELETED")

    def test_dynamodb_engine_recovers_creation_and_keeps_delete_pending(self):
        state = {"status": "CREATING", "tags": {}}
        table = {"TableId": "generation-one"}
        client = Mock()

        def create_table(**kwargs):
            table["TableArn"] = (
                "arn:aws:dynamodb:us-east-1:325880643273:table/" + kwargs["TableName"]
            )
            state["tags"] = {tag["Key"]: tag["Value"] for tag in kwargs["Tags"]}
            return {"TableDescription": table}

        def describe_table(**kwargs):
            if state["status"] == "MISSING":
                raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "DescribeTable")
            return {"Table": {**table, "TableStatus": state["status"]}}

        def tag_resource(**kwargs):
            state["tags"].update({tag["Key"]: tag["Value"] for tag in kwargs["Tags"]})

        def delete_table(**kwargs):
            state["status"] = "MISSING"
            return {"TableDescription": table}

        client.create_table.side_effect = create_table
        client.describe_table.side_effect = describe_table
        client.list_tags_of_resource.side_effect = lambda **kwargs: {
            "Tags": [{"Key": key, "Value": value} for key, value in state["tags"].items()]
        }
        client.tag_resource.side_effect = tag_resource
        client.delete_table.side_effect = delete_table
        self.session.client.return_value = client
        identity = {"Account": "325880643273", "Arn": "test"}
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value=identity):
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "not ready"):
                executor.create(self.session, root, ["dynamodb"], {})
            run = manifests.inventory(root)[0]
            self.assertEqual(run["resources"][0]["status"], "UNVERIFIED")
            state["status"] = "ACTIVE"
            self.assertFalse(executor.recover(self.session, root, run["run_id"])[1])
            run = manifests.load(root, run["run_id"])
            executor.change(self.session, root, run, run["resources"], "tag", {"purpose": "test"})
            self.assertEqual(state["tags"]["purpose"], "test")
            run = manifests.load(root, run["run_id"])
            with self.assertRaisesRegex(ValueError, "absence is not confirmed"):
                executor.change(self.session, root, run, run["resources"], "delete")
            saved = manifests.load(root, run["run_id"])["resources"][0]
            self.assertEqual(saved["status"], "DELETE_PENDING")
            self.assertTrue(saved["delete_acknowledged"])


if __name__ == "__main__":
    unittest.main()
