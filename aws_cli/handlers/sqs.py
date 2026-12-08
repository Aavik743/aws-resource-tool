"""Disposable SQS queues with best-effort identity checks."""

import time
import uuid
from urllib.parse import urlparse

from botocore.config import Config
from botocore.exceptions import ClientError

from ..auth import caller_identity
from ..models import CreatedResource, Dependency
from ..safety import EXPECTED_ACCOUNT, require_allowed_account


class SQSHandler:
    @staticmethod
    def client(session):
        return session.client("sqs", config=Config(retries={"total_max_attempts": 1}))

    @staticmethod
    def name(session, resource_id: str) -> str:
        parsed = urlparse(resource_id)
        parts = parsed.path.split("/")
        if session.get_partition_for_region(session.region_name) != "aws" or \
                parsed.scheme != "https" or parsed.netloc != f"sqs.{session.region_name}.amazonaws.com" or \
                parsed.query or parsed.fragment or len(parts) != 3 or parts[1] != EXPECTED_ACCOUNT or \
                not parts[2].startswith("aws-resource-"):
            raise ValueError("Queue URL does not match the allowed account and region.")
        name = parts[2]
        try:
            if str(uuid.UUID(name.removeprefix("aws-resource-"))) != name.removeprefix("aws-resource-"):
                raise ValueError
        except ValueError as exc:
            raise ValueError("Invalid tool queue name.") from exc
        return name

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("An SQS queue does not accept dependencies.")
        expected = f"https://sqs.{session.region_name}.amazonaws.com/{EXPECTED_ACCOUNT}/{name}"
        self.name(session, expected)
        client = self.client(session)
        try:
            client.get_queue_url(QueueName=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in (
                "QueueDoesNotExist", "AWS.SimpleQueueService.NonExistentQueue"
            ):
                raise
        else:
            raise ValueError("Queue name already exists; refusing creation.")
        response = client.create_queue(QueueName=name)
        resource_id = response.get("QueueUrl", "")
        request_id = response.get("ResponseMetadata", {}).get("RequestId")
        identity = f"request-id:{request_id}" if resource_id == expected and request_id else ""
        return CreatedResource(resource_id, identity)

    def attributes(self, session, resource_id: str, names: list[str]) -> dict:
        name = self.name(session, resource_id)
        result = self.client(session).get_queue_attributes(
            QueueUrl=resource_id, AttributeNames=["QueueArn", *names]
        ).get("Attributes", {})
        if result.get("QueueArn") != f"arn:aws:sqs:{session.region_name}:{EXPECTED_ACCOUNT}:{name}":
            raise ValueError("Queue account, region, or ARN could not be verified.")
        return result

    def creation_identity(self, session, resource_id: str, identity: str) -> str:
        time.sleep(1)
        created = self.attributes(session, resource_id, ["CreatedTimestamp"]).get("CreatedTimestamp")
        if not isinstance(created, str) or not created.isdigit():
            raise ValueError("Queue creation timestamp could not be verified.")
        return f"{identity};created:{created}"

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        request, separator, created = identity.partition(";created:")
        if not request.startswith("request-id:") or not request[len("request-id:"):] or \
                not separator or not created.isdigit():
            return False
        return self.attributes(session, resource_id, ["CreatedTimestamp"]).get("CreatedTimestamp") == created

    def initialize_tags(self, session, resource_id: str, identity: str, tags: dict[str, str]) -> None:
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Queue identity has changed.")
        if self.read_tags(session, resource_id):
            raise ValueError("Queue already has tags; refusing to modify it.")
        self.client(session).tag_queue(QueueUrl=resource_id, Tags=tags)

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        self.name(session, resource_id)
        return self.client(session).list_queue_tags(QueueUrl=resource_id).get("Tags", {})

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        self.name(session, resource_id)
        remove = sorted(key for key, value in changes.items() if value is None)
        add = {key: value for key, value in changes.items() if value is not None}
        if remove:
            self.client(session).untag_queue(QueueUrl=resource_id, TagKeys=remove)
        if add:
            if remove:
                require_allowed_account(caller_identity(session))
            self.client(session).tag_queue(QueueUrl=resource_id, Tags=add)

    def delete(self, session, resource_id: str) -> None:
        names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
                 "ApproximateNumberOfMessagesDelayed"]
        attributes = self.attributes(session, resource_id, names)
        if any(attributes.get(name) != "0" for name in names):
            raise ValueError("Queue may contain messages; refusing deletion.")
        self.client(session).delete_queue(QueueUrl=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        try:
            self.attributes(session, resource_id, [])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in (
                "QueueDoesNotExist", "AWS.SimpleQueueService.NonExistentQueue"
            ):
                raise ValueError("Queue absence cannot be confirmed automatically.") from exc
            raise
        return True
