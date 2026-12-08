"""Minimal CloudFormation stack with a service-generated immutable stack ID."""

import json

from botocore.config import Config

from ..models import CreatedResource, Dependency

TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
}
RESOURCE_TYPES = ["AWS::CloudFormation::WaitConditionHandle"]
STABLE_STATES = {"CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"}


class CloudFormationHandler:
    """Create and manage only the tool's fixed, minimal stack template."""

    @staticmethod
    def client(session):
        return session.client("cloudformation", config=Config(retries={"total_max_attempts": 1}))

    def stack(self, session, resource_id: str) -> dict:
        if not resource_id:
            raise ValueError("A stack ID is required.")
        stacks = self.client(session).describe_stacks(StackName=resource_id)["Stacks"]
        if len(stacks) != 1 or stacks[0].get("StackId") != resource_id:
            raise ValueError("The exact tracked stack could not be verified.")
        return stacks[0]

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("The minimal stack does not accept dependencies.")
        response = self.client(session).create_stack(
            StackName=name,
            TemplateBody=json.dumps(TEMPLATE),
            ResourceTypes=RESOURCE_TYPES,
            Tags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
            ClientRequestToken=name,
        )
        stack_id = response["StackId"]
        return CreatedResource(stack_id, stack_id)

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        if identity != resource_id:
            return False
        stack = self.stack(session, resource_id)
        if stack["StackStatus"] not in STABLE_STATES:
            raise ValueError(f"Stack is not ready for mutation: {stack['StackStatus']}.")
        body = self.client(session).get_template(StackName=resource_id)["TemplateBody"]
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except json.JSONDecodeError:
                return False
        return body == TEMPLATE

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        stack = self.stack(session, resource_id)
        if stack["StackStatus"] not in STABLE_STATES:
            raise ValueError(f"Stack tags are not ready: {stack['StackStatus']}.")
        return {tag["Key"]: tag["Value"] for tag in stack.get("Tags", [])}

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        current = self.read_tags(session, resource_id)
        updated = current.copy()
        for key, value in changes.items():
            if value is None:
                updated.pop(key, None)
            else:
                updated[key] = value
        if updated != current:
            self.client(session).update_stack(
                StackName=resource_id,
                UsePreviousTemplate=True,
                ResourceTypes=RESOURCE_TYPES,
                Tags=[{"Key": key, "Value": value} for key, value in sorted(updated.items())],
            )

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_stack(StackName=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        return self.stack(session, resource_id)["StackStatus"] != "DELETE_COMPLETE"
