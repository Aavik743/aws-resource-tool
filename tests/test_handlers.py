"""Offline contract tests for registered Boto3 handlers."""

import json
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
from aws_cli.handlers.cloudformation import CloudFormationHandler, RESOURCE_TYPES, TEMPLATE
from aws_cli.models import CreatedResource
from aws_cli.registry import HANDLERS


class HandlerTests(unittest.TestCase):
    def setUp(self):
        session = boto3.Session(
            aws_access_key_id="test", aws_secret_access_key="test", region_name="us-east-1"
        )
        self.client = session.client("cloudformation", config=Config(retries={"total_max_attempts": 1}))
        self.stubber = Stubber(self.client)
        self.stubber.activate()
        self.addCleanup(self.stubber.deactivate)
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        self.handler = CloudFormationHandler()
        self.stack_id = "arn:aws:cloudformation:us-east-1:325880643273:stack/test/1234"
        self.tags = {"team": "omnitrix", "managed-by": "aws-resource-tool",
                     "created-by": "tester", "run-id": "test-run"}

    def stack(self, status="CREATE_COMPLETE", tags=None):
        if tags is None:
            tags = self.tags
        return {
            "StackId": self.stack_id, "StackName": "test",
            "CreationTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
            "StackStatus": status,
            "Tags": [{"Key": key, "Value": value} for key, value in sorted(tags.items())],
        }

    def describe(self, status="CREATE_COMPLETE", tags=None):
        self.stubber.add_response(
            "describe_stacks", {"Stacks": [self.stack(status, tags)]},
            {"StackName": self.stack_id},
        )

    def test_registered_handler_lifecycle(self):
        for key, handler in (("cloudformation", HANDLERS["cloudformation"]),):
            with self.subTest(key=key):
                self.assertIsInstance(handler, CloudFormationHandler)
                self.stubber.add_response("create_stack", {"StackId": self.stack_id}, {
                    "StackName": "test", "TemplateBody": json.dumps(TEMPLATE),
                    "ResourceTypes": RESOURCE_TYPES,
                    "Tags": [{"Key": key, "Value": value} for key, value in sorted(self.tags.items())],
                    "ClientRequestToken": "test",
                })
                receipt = handler.create(self.session, "test", self.tags, {})
                self.assertEqual(receipt, CreatedResource(self.stack_id, self.stack_id))
                self.describe()
                self.assertTrue(handler.exists(self.session, receipt.resource_id))
                self.describe()
                self.stubber.add_response("get_template", {"TemplateBody": json.dumps(TEMPLATE)},
                                          {"StackName": self.stack_id})
                self.assertTrue(handler.matches_identity(self.session, receipt.resource_id, receipt.identity))
                self.describe()
                self.assertEqual(handler.read_tags(self.session, receipt.resource_id), self.tags)
                updated = {**self.tags, "purpose": "test"}
                self.describe()
                self.stubber.add_response("update_stack", {"StackId": self.stack_id}, {
                    "StackName": self.stack_id, "UsePreviousTemplate": True,
                    "ResourceTypes": RESOURCE_TYPES,
                    "Tags": [{"Key": key, "Value": value} for key, value in sorted(updated.items())],
                })
                handler.update_tags(self.session, receipt.resource_id, {"purpose": "test"})
                self.describe("UPDATE_COMPLETE", updated)
                self.assertEqual(handler.read_tags(self.session, receipt.resource_id), updated)
                self.stubber.add_response("delete_stack", {}, {"StackName": self.stack_id})
                handler.delete(self.session, receipt.resource_id)
                self.describe("DELETE_IN_PROGRESS")
                self.assertTrue(handler.exists(self.session, receipt.resource_id))
                self.describe("DELETE_COMPLETE")
                self.assertFalse(handler.exists(self.session, receipt.resource_id))
                self.stubber.assert_no_pending_responses()
                for call in self.session.client.call_args_list:
                    self.assertEqual(call.args[0], "cloudformation")
                    self.assertEqual(call.kwargs["config"].retries["total_max_attempts"], 1)

    def test_changed_template_or_identity_is_rejected(self):
        self.assertFalse(self.handler.matches_identity(self.session, self.stack_id, "other"))
        self.describe()
        self.stubber.add_response(
            "get_template", {"TemplateBody": '{"Resources":{"Other":{"Type":"AWS::S3::Bucket"}}}'},
            {"StackName": self.stack_id},
        )
        self.assertFalse(self.handler.matches_identity(self.session, self.stack_id, self.stack_id))

    def test_in_progress_or_failed_stack_is_not_ready(self):
        for state in ("CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS", "ROLLBACK_COMPLETE"):
            with self.subTest(state=state):
                self.describe(state)
                with self.assertRaisesRegex(ValueError, "not ready"):
                    self.handler.matches_identity(self.session, self.stack_id, self.stack_id)

    def test_missing_stack_error_is_not_treated_as_deleted(self):
        self.stubber.add_client_error(
            "describe_stacks", service_error_code="ValidationError",
            service_message="Stack not found", expected_params={"StackName": self.stack_id}
        )
        with self.assertRaises(ClientError):
            self.handler.exists(self.session, self.stack_id)

    def test_tag_removal_preserves_other_tags_and_noop_skips_update(self):
        current = {**self.tags, "purpose": "test"}
        self.describe("UPDATE_COMPLETE", current)
        self.stubber.add_response("update_stack", {"StackId": self.stack_id}, {
            "StackName": self.stack_id, "UsePreviousTemplate": True,
            "ResourceTypes": RESOURCE_TYPES,
            "Tags": [{"Key": key, "Value": value} for key, value in sorted(self.tags.items())],
        })
        self.handler.update_tags(self.session, self.stack_id, {"purpose": None})
        self.describe()
        self.handler.update_tags(self.session, self.stack_id, {"purpose": None})
        self.stubber.assert_no_pending_responses()

    def test_engine_recovers_asynchronous_lifecycle(self):
        state = {"status": "CREATE_IN_PROGRESS", "tags": {}}
        client = Mock()
        def create_stack(**kwargs):
            state["tags"] = {tag["Key"]: tag["Value"] for tag in kwargs["Tags"]}
            return {"StackId": self.stack_id}
        def describe_stacks(**kwargs):
            self.assertEqual(kwargs["StackName"], self.stack_id)
            return {"Stacks": [self.stack(state["status"], state["tags"])]}
        def update_stack(**kwargs):
            state["tags"] = {tag["Key"]: tag["Value"] for tag in kwargs["Tags"]}
            state["status"] = "UPDATE_IN_PROGRESS"
            return {"StackId": self.stack_id}
        def delete_stack(**kwargs):
            state["status"] = "DELETE_IN_PROGRESS"
            return {}
        client.create_stack.side_effect = create_stack
        client.describe_stacks.side_effect = describe_stacks
        client.get_template.return_value = {"TemplateBody": json.dumps(TEMPLATE)}
        client.update_stack.side_effect = update_stack
        client.delete_stack.side_effect = delete_stack
        session = Mock(region_name="us-east-1")
        session.client.return_value = client
        identity = {"Account": "325880643273", "Arn": "test-arn"}
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value=identity):
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "not ready"):
                executor.create(session, root, ["cloudformation"], {})
            run = manifests.inventory(root)[0]
            item = run["resources"][0]
            self.assertEqual(item["status"], "UNVERIFIED")
            state["status"] = "CREATE_COMPLETE"
            self.assertFalse(executor.recover(session, root, run["run_id"])[1])
            run = manifests.load(root, run["run_id"])
            with self.assertRaisesRegex(ValueError, "not ready"):
                executor.change(session, root, run, run["resources"], "tag", {"purpose": "test"})
            self.assertEqual(manifests.load(root, run["run_id"])["resources"][0]["status"], "TAG_PENDING")
            state["status"] = "UPDATE_COMPLETE"
            self.assertFalse(executor.recover(session, root, run["run_id"])[1])
            run = manifests.load(root, run["run_id"])
            with self.assertRaisesRegex(ValueError, "pending"):
                executor.change(session, root, run, run["resources"], "delete")
            state["status"] = "DELETE_COMPLETE"
            self.assertFalse(executor.recover(session, root, run["run_id"])[1])
            self.assertEqual(manifests.load(root, run["run_id"])["resources"][0]["status"], "DELETED")


if __name__ == "__main__":
    unittest.main()
