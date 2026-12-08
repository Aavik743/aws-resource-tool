"""Offline tests for S3 bucket lifecycle safeguards."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from aws_cli import executor, manifests
from aws_cli.handlers.s3 import PUBLIC_ACCESS_BLOCK, S3Handler


NAME = "aws-resource-12345678-1234-4234-8234-123456789abc"
ARN = f"arn:aws:s3:::{NAME}"
OWNER = "325880643273"


def error(code):
    return ClientError({"Error": {"Code": code}}, "S3")


class S3Tests(unittest.TestCase):
    def setUp(self):
        self.handler = S3Handler()
        self.session = Mock(region_name="us-east-1")
        self.session.get_partition_for_region.return_value = "aws"
        self.client = Mock()
        self.session.client.return_value = self.client

    def test_create_regions_and_collision_fail_closed(self):
        for region in ("us-east-1", "eu-west-1"):
            with self.subTest(region=region):
                client = boto3.Session(
                    aws_access_key_id="test", aws_secret_access_key="test", region_name=region,
                ).client("s3", config=Config(retries={"total_max_attempts": 1}))
                session = Mock(region_name=region)
                session.get_partition_for_region.return_value = "aws"
                session.client.return_value = client
                with Stubber(client) as stub:
                    stub.add_client_error("head_bucket", service_error_code="404",
                                          expected_params={"Bucket": NAME, "ExpectedBucketOwner": OWNER})
                    params = {"Bucket": NAME}
                    if region != "us-east-1":
                        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
                    stub.add_response("create_bucket", {"ResponseMetadata": {"RequestId": "request-1"}}, params)
                    receipt = self.handler.create(session, NAME, {}, {})
                    self.assertEqual(receipt.resource_id, ARN)
                    self.assertEqual(receipt.identity, f"bucket-name:{NAME};request-id:request-1")
                    stub.assert_no_pending_responses()
        self.client.head_bucket.return_value = {}
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.handler.create(self.session, NAME, {}, {})
        self.client.create_bucket.assert_not_called()
        self.client.head_bucket.side_effect = error("403")
        with self.assertRaises(ClientError):
            self.handler.create(self.session, NAME, {}, {})
        self.client.create_bucket.assert_not_called()
        self.session.get_partition_for_region.return_value = "aws-us-gov"
        with self.assertRaisesRegex(ValueError, "commercial partition"):
            self.handler.create(self.session, NAME, {}, {})
        self.client.create_bucket.assert_not_called()

    def test_create_requires_returned_request_id(self):
        self.client.head_bucket.side_effect = error("404")
        self.client.create_bucket.return_value = {}
        receipt = self.handler.create(self.session, NAME, {}, {})
        self.assertEqual(receipt.resource_id, ARN)
        self.assertEqual(receipt.identity, "")

    def test_missing_request_id_is_checkpointed_without_setup(self):
        self.client.head_bucket.side_effect = error("404")
        self.client.create_bucket.return_value = {}
        identity = {"Account": OWNER, "Arn": "test"}
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value=identity):
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "without creation evidence"):
                executor.create(self.session, root, ["s3"], {})
            record = manifests.inventory(root)[0]["resources"][0]
            self.assertEqual(record["status"], "UNVERIFIED")
            self.assertIsNotNone(record["id"])
            self.assertFalse(record["created"])
            self.client.put_public_access_block.assert_not_called()
            self.client.put_bucket_tagging.assert_not_called()

    def test_region_block_tags_and_unconfirmed_absence(self):
        self.client.head_bucket.return_value = {"BucketRegion": "us-east-1"}
        self.client.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": PUBLIC_ACCESS_BLOCK.copy()
        }
        identity = f"bucket-name:{NAME};request-id:request-1"
        self.assertTrue(self.handler.matches_identity(self.session, ARN, identity))
        self.client.head_bucket.return_value = {
            "ResponseMetadata": {"HTTPHeaders": {"x-amz-bucket-region": "us-east-1"}}
        }
        self.assertTrue(self.handler.matches_identity(self.session, ARN, identity))
        self.assertFalse(self.handler.matches_identity(self.session, ARN, "other"))
        self.client.get_public_access_block.return_value["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] = False
        with self.assertRaisesRegex(ValueError, "public access block"):
            self.handler.matches_identity(self.session, ARN, identity)
        self.client.head_bucket.return_value = {"BucketRegion": "eu-west-1"}
        with self.assertRaisesRegex(ValueError, "region"):
            self.handler.exists(self.session, ARN)
        self.client.head_bucket.side_effect = error("404")
        with self.assertRaisesRegex(ValueError, "absence cannot be confirmed"):
            self.handler.exists(self.session, ARN)
        with self.assertRaisesRegex(ValueError, "Invalid"):
            self.handler.exists(self.session, "arn:aws:s3:::not-a-tool-bucket")

    def test_existing_tags_block_setup_and_tag_update_preserves_other_tags(self):
        self.client.head_bucket.return_value = {"BucketRegion": "us-east-1"}
        self.client.get_bucket_tagging.return_value = {
            "TagSet": [{"Key": "existing", "Value": "keep"}]
        }
        with self.assertRaisesRegex(ValueError, "already has tags"):
            self.handler.configure_public_access(self.session, ARN)
        self.client.put_public_access_block.assert_not_called()
        self.handler.update_tags(self.session, ARN, {"purpose": "test"})
        self.client.put_bucket_tagging.assert_called_once_with(
            Bucket=NAME, ExpectedBucketOwner=OWNER,
            Tagging={"TagSet": [{"Key": "existing", "Value": "keep"},
                                {"Key": "purpose", "Value": "test"}]},
        )

    def test_create_checkpoint_before_setup_and_safe_lifecycle(self):
        state = {"name": None, "tags": {}, "block": None, "deleted": False, "nonempty": False}
        identity = {"Account": OWNER, "Arn": "test"}
        self.session.client.return_value = self.client
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value=identity):
            root = Path(directory)

            def head_bucket(**kwargs):
                if state["name"] is None or state["deleted"]:
                    raise error("404")
                return {"BucketRegion": "us-east-1"}

            def create_bucket(**kwargs):
                state["name"] = kwargs["Bucket"]
                return {"ResponseMetadata": {"RequestId": "request-1"}}

            def block(**kwargs):
                record = manifests.inventory(root)[0]["resources"][0]
                self.assertEqual(record["status"], "UNVERIFIED")
                self.assertIn("request-id:request-1", record["creation_identity"])
                self.assertEqual(record["id"], f"arn:aws:s3:::{state['name']}")
                state["block"] = kwargs["PublicAccessBlockConfiguration"].copy()

            def get_tags(**kwargs):
                if not state["tags"]:
                    raise error("NoSuchTagSet")
                return {"TagSet": [{"Key": key, "Value": value} for key, value in state["tags"].items()]}

            def put_tags(**kwargs):
                record = manifests.inventory(root)[0]["resources"][0]
                if record["status"] == "UNVERIFIED":
                    self.assertIsNotNone(state["block"])
                    self.assertIn("request-id:request-1", record["creation_identity"])
                state["tags"] = {tag["Key"]: tag["Value"] for tag in kwargs["Tagging"]["TagSet"]}

            def delete(**kwargs):
                self.assertEqual(kwargs, {"Bucket": state["name"], "ExpectedBucketOwner": OWNER})
                if state["nonempty"]:
                    raise error("BucketNotEmpty")
                state["deleted"] = True

            self.client.head_bucket.side_effect = head_bucket
            self.client.create_bucket.side_effect = create_bucket
            self.client.put_public_access_block.side_effect = block
            self.client.get_public_access_block.side_effect = lambda **kwargs: {
                "PublicAccessBlockConfiguration": state["block"]
            }
            self.client.get_bucket_tagging.side_effect = get_tags
            self.client.put_bucket_tagging.side_effect = put_tags
            self.client.delete_bucket.side_effect = delete
            run_id = executor.create(self.session, root, ["s3"], {})
            run = manifests.load(root, run_id)
            self.assertEqual(run["resources"][0]["status"], "ACTIVE")
            executor.change(self.session, root, run, run["resources"], "tag", {"purpose": "test"})
            self.assertEqual(state["tags"]["purpose"], "test")
            run = manifests.load(root, run_id)
            with self.assertRaisesRegex(ValueError, "absence cannot be confirmed"):
                executor.change(self.session, root, run, run["resources"], "delete")
            record = manifests.load(root, run_id)["resources"][0]
            self.assertEqual(record["status"], "DELETE_PENDING")
            self.assertTrue(record["delete_acknowledged"])

    def test_failed_setup_preserves_receipt_and_does_not_retry(self):
        identity = {"Account": OWNER, "Arn": "test"}
        self.client.head_bucket.side_effect = [error("404"), {"BucketRegion": "us-east-1"}]
        self.client.create_bucket.return_value = {"ResponseMetadata": {"RequestId": "request-1"}}
        self.client.get_bucket_tagging.side_effect = error("NoSuchTagSet")
        self.client.put_public_access_block.side_effect = error("AccessDenied")
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value=identity):
            root = Path(directory)
            with self.assertRaises(ClientError):
                executor.create(self.session, root, ["s3"], {})
            record = manifests.inventory(root)[0]["resources"][0]
            self.assertEqual(record["status"], "UNVERIFIED")
            self.assertTrue(record["created"])
            self.assertIn("request-id:request-1", record["creation_identity"])
            self.client.put_bucket_tagging.assert_not_called()
            self.assertEqual(self.client.put_public_access_block.call_count, 1)

    def test_nonempty_delete_error_is_not_forced(self):
        self.client.delete_bucket.side_effect = error("BucketNotEmpty")
        with self.assertRaises(ClientError):
            self.handler.delete(self.session, ARN)
        self.client.delete_bucket.assert_called_once_with(Bucket=NAME, ExpectedBucketOwner=OWNER)

    def test_tag_setup_failure_is_not_retried_by_recovery(self):
        identity = {"Account": OWNER, "Arn": "test"}
        self.client.head_bucket.side_effect = [error("404")] + [{"BucketRegion": "us-east-1"}] * 5
        self.client.create_bucket.return_value = {"ResponseMetadata": {"RequestId": "request-1"}}
        self.client.get_bucket_tagging.side_effect = error("NoSuchTagSet")
        self.client.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": PUBLIC_ACCESS_BLOCK.copy()
        }
        self.client.put_bucket_tagging.side_effect = error("AccessDenied")
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard", return_value=identity):
            root = Path(directory)
            with self.assertRaises(ClientError):
                executor.create(self.session, root, ["s3"], {})
            run = manifests.inventory(root)[0]
            self.assertEqual(run["resources"][0]["status"], "UNVERIFIED")
            with self.assertRaisesRegex(ValueError, "ownership could not be verified"):
                executor.recover(self.session, root, run["run_id"])
            self.assertEqual(self.client.put_public_access_block.call_count, 1)
            self.assertEqual(self.client.put_bucket_tagging.call_count, 1)


if __name__ == "__main__":
    unittest.main()
