"""Disposable SNS topics with best-effort identity checks."""

import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from ..auth import caller_identity
from ..models import CreatedResource, Dependency
from ..safety import EXPECTED_ACCOUNT, require_allowed_account


class SNSHandler:
    @staticmethod
    def client(session):
        return session.client("sns", config=Config(retries={"total_max_attempts": 1}))

    @staticmethod
    def name(session, resource_id: str) -> str:
        prefix = f"arn:aws:sns:{session.region_name}:{EXPECTED_ACCOUNT}:aws-resource-"
        if session.get_partition_for_region(session.region_name) != "aws" or not resource_id.startswith(prefix):
            raise ValueError("Topic ARN does not match the allowed account and region.")
        suffix = resource_id[len(prefix):]
        try:
            if str(uuid.UUID(suffix)) != suffix:
                raise ValueError
        except ValueError as exc:
            raise ValueError("Invalid tool topic name.") from exc
        return "aws-resource-" + suffix

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("An SNS topic does not accept dependencies.")
        expected = f"arn:aws:sns:{session.region_name}:{EXPECTED_ACCOUNT}:{name}"
        self.name(session, expected)
        client = self.client(session)
        try:
            client.get_topic_attributes(TopicArn=expected)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in ("NotFound", "NotFoundException"):
                raise
        else:
            raise ValueError("Topic name already exists; refusing creation.")
        response = client.create_topic(Name=name)
        resource_id = response.get("TopicArn", "")
        request_id = response.get("ResponseMetadata", {}).get("RequestId")
        identity = f"request-id:{request_id}" if resource_id == expected and request_id else ""
        return CreatedResource(resource_id, identity)

    def attributes(self, session, resource_id: str) -> dict:
        self.name(session, resource_id)
        result = self.client(session).get_topic_attributes(TopicArn=resource_id)["Attributes"]
        if result.get("TopicArn") != resource_id or result.get("Owner") != EXPECTED_ACCOUNT:
            raise ValueError("Topic account, region, or ARN could not be verified.")
        return result

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        if not identity.startswith("request-id:") or not identity[len("request-id:"):]:
            return False
        self.attributes(session, resource_id)
        return True

    def initialize_tags(self, session, resource_id: str, identity: str, tags: dict[str, str]) -> None:
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Topic identity could not be verified.")
        if self.read_tags(session, resource_id):
            raise ValueError("Topic already has tags; refusing to modify it.")
        self.client(session).tag_resource(
            ResourceArn=resource_id,
            Tags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
        )

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        self.name(session, resource_id)
        result = self.client(session).list_tags_for_resource(ResourceArn=resource_id)
        return {tag["Key"]: tag["Value"] for tag in result.get("Tags", [])}

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        self.name(session, resource_id)
        remove = sorted(key for key, value in changes.items() if value is None)
        add = [{"Key": key, "Value": value} for key, value in sorted(changes.items()) if value is not None]
        if remove:
            self.client(session).untag_resource(ResourceArn=resource_id, TagKeys=remove)
        if add:
            if remove:
                require_allowed_account(caller_identity(session))
            self.client(session).tag_resource(ResourceArn=resource_id, Tags=add)

    def delete(self, session, resource_id: str) -> None:
        attributes = self.attributes(session, resource_id)
        if any(attributes.get(key) != "0" for key in ("SubscriptionsConfirmed", "SubscriptionsPending")):
            raise ValueError("Topic may have subscriptions; refusing deletion.")
        self.client(session).delete_topic(TopicArn=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        try:
            self.attributes(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ("NotFound", "NotFoundException"):
                raise ValueError("Topic absence cannot be confirmed automatically.") from exc
            raise
        return True
