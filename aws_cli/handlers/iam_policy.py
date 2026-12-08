"""Disposable IAM policies with best-effort generation checks."""

import json
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from ..auth import caller_identity
from ..models import CreatedResource, Dependency
from ..safety import EXPECTED_ACCOUNT, require_allowed_account


class IAMPolicyHandler:
    @staticmethod
    def client(session):
        return session.client("iam", config=Config(retries={"total_max_attempts": 1}))

    @staticmethod
    def validate_arn(session, resource_id: str) -> None:
        prefix = f"arn:aws:iam::{EXPECTED_ACCOUNT}:policy/aws-resource-"
        if session.get_partition_for_region(session.region_name) != "aws" or not resource_id.startswith(prefix):
            raise ValueError("Policy ARN does not match the allowed account and partition.")
        suffix = resource_id[len(prefix):]
        try:
            if str(uuid.UUID(suffix)) != suffix:
                raise ValueError
        except ValueError as exc:
            raise ValueError("Invalid tool policy name.") from exc

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("An IAM policy does not accept dependencies.")
        expected = f"arn:aws:iam::{EXPECTED_ACCOUNT}:policy/{name}"
        self.validate_arn(session, expected)
        document = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Deny", "Action": "iam:ListAccountAliases", "Resource": "*"}
        ]}
        response = self.client(session).create_policy(
            PolicyName=name, PolicyDocument=json.dumps(document),
            Tags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
        )
        policy = response.get("Policy", {})
        arn = policy.get("Arn", "")
        identity = policy.get("PolicyId", "") if arn == expected else ""
        return CreatedResource(arn, identity)

    def policy(self, session, resource_id: str) -> dict:
        self.validate_arn(session, resource_id)
        policy = self.client(session).get_policy(PolicyArn=resource_id)["Policy"]
        if policy.get("Arn") != resource_id:
            raise ValueError("The exact tracked policy could not be verified.")
        return policy

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        return bool(identity) and self.policy(session, resource_id).get("PolicyId") == identity

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        self.validate_arn(session, resource_id)
        client = self.client(session)
        tags = {}
        marker = None
        while True:
            args = {"PolicyArn": resource_id}
            if marker:
                args["Marker"] = marker
            result = client.list_policy_tags(**args)
            tags.update({item["Key"]: item["Value"] for item in result.get("Tags", [])})
            if not result.get("IsTruncated"):
                return tags
            marker = result.get("Marker")
            if not marker:
                raise ValueError("IAM tag pagination returned no continuation marker.")

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        self.validate_arn(session, resource_id)
        client = self.client(session)
        remove = sorted(key for key, value in changes.items() if value is None)
        add = [{"Key": key, "Value": value} for key, value in sorted(changes.items()) if value is not None]
        if remove:
            client.untag_policy(PolicyArn=resource_id, TagKeys=remove)
        if add:
            if remove:
                require_allowed_account(caller_identity(session))
            client.tag_policy(PolicyArn=resource_id, Tags=add)

    def delete(self, session, resource_id: str) -> None:
        policy = self.policy(session, resource_id)
        if policy.get("AttachmentCount") != 0 or policy.get("PermissionsBoundaryUsageCount") != 0:
            raise ValueError("Policy is attached or used as a boundary; refusing deletion.")
        versions = self.client(session).list_policy_versions(PolicyArn=resource_id)
        items = versions.get("Versions", [])
        if versions.get("IsTruncated") or len(items) != 1 or items[0].get("IsDefaultVersion") is not True:
            raise ValueError("Policy has additional or unverifiable versions; refusing deletion.")
        self.client(session).delete_policy(PolicyArn=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        try:
            self.policy(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                raise ValueError("Policy absence cannot be confirmed by an eventually consistent read.") from exc
            raise
        return True
