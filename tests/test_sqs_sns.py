"""Offline tests for SQS and SNS disposable resources."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import Stubber

from aws_cli import executor, manifests, registry
from aws_cli.handlers.sns import SNSHandler
from aws_cli.handlers.sqs import SQSHandler
from aws_cli.safety import AccountError


ACCOUNT = "325880643273"
NAME = "aws-resource-12345678-1234-4234-8234-123456789abc"
QUEUE = f"https://sqs.us-east-1.amazonaws.com/{ACCOUNT}/{NAME}"
TOPIC = f"arn:aws:sns:us-east-1:{ACCOUNT}:{NAME}"


def error(code):
    return ClientError({"Error": {"Code": code}}, "Test")


class MessagingTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock(region_name="us-east-1")
        self.session.get_partition_for_region.return_value = "aws"
        self.client = Mock()
        self.session.client.return_value = self.client
        self.identity = {"Account": ACCOUNT, "Arn": "test"}

    def test_create_api_requests_and_existing_resource_refusal(self):
        boto = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test",
                            region_name="us-east-1")
        for kind, handler, missing, create, precheck, expected in (
            ("sqs", SQSHandler(), "QueueDoesNotExist", "create_queue", "get_queue_url", QUEUE),
            ("sns", SNSHandler(), "NotFound", "create_topic", "get_topic_attributes", TOPIC),
        ):
            with self.subTest(kind=kind):
                client = boto.client(kind, config=Config(retries={"total_max_attempts": 1}))
                session = Mock(region_name="us-east-1")
                session.get_partition_for_region.return_value = "aws"
                session.client.return_value = client
                pre_params = {"QueueName": NAME} if kind == "sqs" else {"TopicArn": TOPIC}
                create_params = {"QueueName": NAME} if kind == "sqs" else {"Name": NAME}
                output = {"QueueUrl": expected} if kind == "sqs" else {"TopicArn": expected}
                with Stubber(client) as stub:
                    stub.add_client_error(precheck, service_error_code=missing, expected_params=pre_params)
                    stub.add_response(create, {**output, "ResponseMetadata": {"RequestId": "request-1"}},
                                      create_params)
                    receipt = handler.create(session, NAME, {}, {})
                    self.assertEqual((receipt.resource_id, receipt.identity), (expected, "request-id:request-1"))
                    stub.assert_no_pending_responses()
                self.client.reset_mock()
                if kind == "sqs":
                    self.client.get_queue_url.return_value = {"QueueUrl": QUEUE}
                else:
                    self.client.get_topic_attributes.return_value = {"Attributes": {}}
                with self.assertRaisesRegex(ValueError, "already exists"):
                    handler.create(self.session, NAME, {}, {})
                getattr(self.client, create).assert_not_called()

    def test_receipt_without_request_id_and_invalid_scope_fail_closed(self):
        self.client.get_queue_url.side_effect = error("QueueDoesNotExist")
        self.client.create_queue.return_value = {"QueueUrl": QUEUE}
        receipt = SQSHandler().create(self.session, NAME, {}, {})
        self.assertEqual((receipt.resource_id, receipt.identity), (QUEUE, ""))
        with self.assertRaisesRegex(ValueError, "account and region"):
            SQSHandler().name(self.session, QUEUE.replace(ACCOUNT, "000000000000"))
        with self.assertRaisesRegex(ValueError, "account and region"):
            SNSHandler().name(self.session, TOPIC.replace("us-east-1", "eu-west-1"))

    def test_denied_precheck_never_creates(self):
        for kind, handler, precheck, create in (
            ("sqs", SQSHandler(), "get_queue_url", "create_queue"),
            ("sns", SNSHandler(), "get_topic_attributes", "create_topic"),
        ):
            with self.subTest(kind=kind):
                client = Mock()
                self.session.client.return_value = client
                getattr(client, precheck).side_effect = error("AccessDenied")
                with self.assertRaises(ClientError):
                    handler.create(self.session, NAME, {}, {})
                getattr(client, create).assert_not_called()

    def test_combined_tag_changes_recheck_account_before_second_mutation(self):
        for kind, handler, resource_id, untag, tag in (
            ("sqs", SQSHandler(), QUEUE, "untag_queue", "tag_queue"),
            ("sns", SNSHandler(), TOPIC, "untag_resource", "tag_resource"),
        ):
            with self.subTest(kind=kind):
                client = Mock()
                self.session.client.return_value = client
                with patch(f"aws_cli.handlers.{kind}.caller_identity",
                           return_value={"Account": "000000000000"}):
                    with self.assertRaises(AccountError):
                        handler.update_tags(self.session, resource_id, {"old": None, "new": "value"})
                getattr(client, untag).assert_called_once()
                getattr(client, tag).assert_not_called()

    def test_identity_existing_tags_and_nonempty_deletion(self):
        queue = SQSHandler()
        queue_arn = f"arn:aws:sqs:us-east-1:{ACCOUNT}:{NAME}"
        self.client.get_queue_attributes.return_value = {
            "Attributes": {"QueueArn": queue_arn, "CreatedTimestamp": "123",
                           "ApproximateNumberOfMessages": "1",
                           "ApproximateNumberOfMessagesNotVisible": "0",
                           "ApproximateNumberOfMessagesDelayed": "0"}
        }
        self.assertFalse(queue.matches_identity(self.session, QUEUE, "request-id:req;created:456"))
        with self.assertRaisesRegex(ValueError, "contain messages"):
            queue.delete(self.session, QUEUE)
        self.client.delete_queue.assert_not_called()
        self.client.list_queue_tags.return_value = {"Tags": {"other": "value"}}
        with self.assertRaisesRegex(ValueError, "already has tags"):
            queue.initialize_tags(self.session, QUEUE, "request-id:req;created:123", {"team": "x"})
        self.client.tag_queue.assert_not_called()

        topic = SNSHandler()
        self.client.get_topic_attributes.return_value = {
            "Attributes": {"TopicArn": TOPIC, "Owner": ACCOUNT,
                           "SubscriptionsConfirmed": "1", "SubscriptionsPending": "0"}
        }
        with self.assertRaisesRegex(ValueError, "subscriptions"):
            topic.delete(self.session, TOPIC)
        self.client.delete_topic.assert_not_called()
        self.client.list_tags_for_resource.return_value = {"Tags": [{"Key": "other", "Value": "value"}]}
        with self.assertRaisesRegex(ValueError, "already has tags"):
            topic.initialize_tags(self.session, TOPIC, "request-id:req", {"team": "x"})
        self.client.tag_resource.assert_not_called()

    def test_lifecycle_and_receipt_checkpoint_for_each_service(self):
        for kind in ("sqs", "sns"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = {"name": None, "tags": {}, "deleted": False}
                client = Mock()
                self.session.client.return_value = client

                def precheck(**kwargs):
                    if state["name"] is None or state["deleted"]:
                        raise error("QueueDoesNotExist" if kind == "sqs" else "NotFound")
                    if kind == "sqs":
                        return {"QueueUrl": state["id"]}
                    return {"Attributes": {"TopicArn": state["id"], "Owner": ACCOUNT,
                                           "SubscriptionsConfirmed": "0", "SubscriptionsPending": "0"}}

                def create(**kwargs):
                    state["name"] = kwargs.get("QueueName") or kwargs.get("Name")
                    state["id"] = (f"https://sqs.us-east-1.amazonaws.com/{ACCOUNT}/{state['name']}"
                                   if kind == "sqs" else
                                   f"arn:aws:sns:us-east-1:{ACCOUNT}:{state['name']}")
                    field = "QueueUrl" if kind == "sqs" else "TopicArn"
                    return {field: state["id"], "ResponseMetadata": {"RequestId": "request-1"}}

                def attributes(**kwargs):
                    if state["deleted"]:
                        raise error("QueueDoesNotExist" if kind == "sqs" else "NotFound")
                    return {"Attributes": {
                        "QueueArn": f"arn:aws:sqs:us-east-1:{ACCOUNT}:{state['name']}",
                        "CreatedTimestamp": "123",
                        "ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0",
                        "ApproximateNumberOfMessagesDelayed": "0",
                    }}

                def tag(**kwargs):
                    record = manifests.inventory(root)[0]["resources"][0]
                    if record["status"] == "UNVERIFIED":
                        self.assertEqual(record["id"], state["id"])
                        self.assertIn("request-id:request-1", record["creation_identity"])
                        if kind == "sqs":
                            self.assertIn("created:123", record["creation_identity"])
                    tags = kwargs["Tags"]
                    state["tags"].update(tags if kind == "sqs" else
                                         {tag["Key"]: tag["Value"] for tag in tags})

                def untag(**kwargs):
                    for key in kwargs["TagKeys"]:
                        state["tags"].pop(key, None)

                def delete(**kwargs):
                    state["deleted"] = True
                    return {}

                if kind == "sqs":
                    client.get_queue_url.side_effect = precheck
                    client.create_queue.side_effect = create
                    client.get_queue_attributes.side_effect = attributes
                    client.list_queue_tags.side_effect = lambda **kwargs: {"Tags": state["tags"].copy()}
                    client.tag_queue.side_effect = tag
                    client.untag_queue.side_effect = untag
                    client.delete_queue.side_effect = delete
                else:
                    client.get_topic_attributes.side_effect = precheck
                    client.create_topic.side_effect = create
                    client.list_tags_for_resource.side_effect = lambda **kwargs: {
                        "Tags": [{"Key": key, "Value": value} for key, value in state["tags"].items()]
                    }
                    client.tag_resource.side_effect = tag
                    client.untag_resource.side_effect = untag
                    client.delete_topic.side_effect = delete
                handler = SQSHandler() if kind == "sqs" else SNSHandler()
                with patch.dict(registry.HANDLERS, {kind: handler}), \
                        patch("aws_cli.executor.guard", return_value=self.identity), \
                        patch("aws_cli.handlers.sqs.time.sleep"):
                    run_id = executor.create(self.session, root, [kind], {})
                    run = manifests.load(root, run_id)
                    self.assertEqual(run["resources"][0]["status"], "ACTIVE")
                    executor.change(self.session, root, run, run["resources"], "tag", {"purpose": "test"})
                    self.assertEqual(state["tags"]["purpose"], "test")
                    run = manifests.load(root, run_id)
                    executor.change(self.session, root, run, run["resources"], "tag", {"purpose": None})
                    self.assertNotIn("purpose", state["tags"])
                    run = manifests.load(root, run_id)
                    with self.assertRaisesRegex(ValueError, "absence cannot be confirmed"):
                        executor.change(self.session, root, run, run["resources"], "delete")
                    saved = manifests.load(root, run_id)["resources"][0]
                    self.assertEqual(saved["status"], "DELETE_PENDING")
                    self.assertTrue(saved["delete_acknowledged"])

    def test_failed_setup_keeps_receipt_without_retry(self):
        self.client.get_topic_attributes.side_effect = [
            error("NotFound"), {"Attributes": {"TopicArn": TOPIC, "Owner": ACCOUNT}}
        ]
        self.client.create_topic.return_value = {
            "TopicArn": TOPIC, "ResponseMetadata": {"RequestId": "request-1"}
        }
        self.client.list_tags_for_resource.return_value = {"Tags": []}
        self.client.tag_resource.side_effect = error("AccessDenied")
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(registry.HANDLERS, {"sns": SNSHandler()}), \
                patch("aws_cli.executor.guard", return_value=self.identity), \
                patch("aws_cli.executor.uuid.uuid4") as make_uuid:
            import uuid
            make_uuid.side_effect = [uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
                                     uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
                                     uuid.UUID("12345678-1234-4234-8234-123456789abc")]
            root = Path(directory)
            with self.assertRaises(ClientError):
                executor.create(self.session, root, ["sns"], {})
            saved = manifests.inventory(root)[0]["resources"][0]
            self.assertEqual(saved["status"], "UNVERIFIED")
            self.assertEqual(saved["id"], TOPIC)
            self.assertEqual(saved["creation_identity"], "request-id:request-1")
            self.client.get_topic_attributes.side_effect = None
            self.client.get_topic_attributes.return_value = {"Attributes": {
                "TopicArn": TOPIC, "Owner": ACCOUNT
            }}
            with self.assertRaisesRegex(ValueError, "ownership could not be verified"):
                executor.recover(self.session, root, manifests.inventory(root)[0]["run_id"])
            self.assertEqual(self.client.tag_resource.call_count, 1)

    def test_ambiguous_create_is_not_retried_or_adopted(self):
        for kind, handler, precheck, create, missing in (
            ("sqs", SQSHandler(), "get_queue_url", "create_queue", "QueueDoesNotExist"),
            ("sns", SNSHandler(), "get_topic_attributes", "create_topic", "NotFound"),
        ):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                client = Mock()
                self.session.client.return_value = client
                getattr(client, precheck).side_effect = error(missing)
                getattr(client, create).side_effect = EndpointConnectionError(endpoint_url="https://example.invalid")
                with patch.dict(registry.HANDLERS, {kind: handler}), \
                        patch("aws_cli.executor.guard", return_value=self.identity):
                    with self.assertRaises(EndpointConnectionError):
                        executor.create(self.session, root, [kind], {})
                    run = manifests.inventory(root)[0]
                    self.assertEqual(run["resources"][0]["status"], "CREATING")
                    results, unresolved = executor.recover(self.session, root, run["run_id"])
                    self.assertTrue(unresolved)
                    self.assertIn("uncertain creation", results[0])
                getattr(client, create).assert_called_once()


if __name__ == "__main__":
    unittest.main()
