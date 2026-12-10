"""Internal ELBv2 target-group support for managed Network Load Balancers."""

import json
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency

_RETRIES = Config(retries={"total_max_attempts": 1})
_IDENTITY_FIELDS = ("TargetGroupArn", "TargetGroupName", "Protocol", "Port", "VpcId", "TargetType")


class TargetGroupHandler:
    @staticmethod
    def client(session):
        return session.client("elbv2", config=_RETRIES)

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if kinds != ["vpc"]:
            raise ValueError("A managed target group requires one dedicated VPC.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("A managed target group requires an explicit listener port.")

    def create_for_listener(self, session, name: str, tags: dict[str, str],
                            dependencies: dict[str, Dependency], port: int) -> CreatedResource:
        values = list(dependencies.values())
        if len(values) != 1 or values[0].kind != "vpc" or not values[0].resource_id or \
                type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("A managed target group requires one VPC and a valid TCP port.")
        actual_name = f"tg{uuid.uuid4().hex[:30]}"
        response = self.client(session).create_target_group(
            Name=actual_name, Protocol="TCP", Port=port, VpcId=values[0].resource_id,
            TargetType="instance",
            Tags=[{"Key": key, "Value": value} for key, value in
                  sorted({**tags, "Name": actual_name}.items())],
        )
        groups = response.get("TargetGroups")
        if not isinstance(groups, list) or len(groups) != 1 or not isinstance(groups[0], dict):
            return CreatedResource("", "")
        group = groups[0]
        resource_id = group.get("TargetGroupArn")
        if not isinstance(resource_id, str) or not resource_id or \
                group.get("TargetGroupName") != actual_name or group.get("Protocol") != "TCP" or \
                group.get("Port") != port or group.get("VpcId") != values[0].resource_id or \
                group.get("TargetType") != "instance":
            return CreatedResource(resource_id if isinstance(resource_id, str) else "", "")
        return CreatedResource(resource_id, self._identity(group))

    @staticmethod
    def _identity(group: dict) -> str:
        return json.dumps({key: group.get(key) for key in _IDENTITY_FIELDS},
                          sort_keys=True, separators=(",", ":"))

    def _group(self, session, resource_id: str) -> dict | None:
        values = self.client(session).describe_target_groups(TargetGroupArns=[resource_id]).get("TargetGroups")
        if not isinstance(values, list):
            raise ValueError("Target group response is incomplete.")
        if not values:
            return None
        if len(values) != 1 or not isinstance(values[0], dict) or values[0].get("TargetGroupArn") != resource_id:
            raise ValueError("The exact tracked target group could not be verified.")
        return values[0]

    def exists(self, session, resource_id: str) -> bool:
        try:
            return self._group(session, resource_id) is not None
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "TargetGroupNotFound":
                return False
            raise

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        group = self._group(session, resource_id)
        if not (isinstance(expected, dict) and group is not None and \
            expected.get("TargetGroupArn") == resource_id and \
                expected == {key: group.get(key) for key in _IDENTITY_FIELDS}):
            return False
        targets = self.client(session).describe_target_health(TargetGroupArn=resource_id).get(
            "TargetHealthDescriptions"
        )
        return isinstance(targets, list) and not targets

    def unshared(self, session, resource_id: str, parent_id: str | None) -> bool:
        group = self._group(session, resource_id)
        if group is None or not isinstance(group.get("LoadBalancerArns"), list):
            return False
        return len(group["LoadBalancerArns"]) <= 1 and all(
            arn == parent_id and parent_id is not None for arn in group["LoadBalancerArns"]
        )

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        values = self.client(session).describe_tags(ResourceArns=[resource_id]).get("TagDescriptions")
        if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict) or \
                values[0].get("ResourceArn") != resource_id or not isinstance(values[0].get("Tags"), list):
            raise ValueError("Target group tags could not be verified.")
        tags = values[0]["Tags"]
        if any(not isinstance(item, dict) or not isinstance(item.get("Key"), str) or
               not isinstance(item.get("Value"), str) for item in tags):
            raise ValueError("Target group tags could not be verified.")
        return {item["Key"]: item["Value"] for item in tags}

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        additions = [{"Key": key, "Value": value} for key, value in changes.items() if value is not None]
        removals = [key for key, value in changes.items() if value is None]
        if additions:
            self.client(session).add_tags(ResourceArns=[resource_id], Tags=additions)
        if removals:
            self.client(session).remove_tags(ResourceArns=[resource_id], TagKeys=removals)

    def ensure_deletable(self, session, resource_id: str) -> None:
        group = self._group(session, resource_id)
        if group is None or group.get("LoadBalancerArns") != []:
            raise ValueError("Target group associations must be confirmed absent before deletion.")
        targets = self.client(session).describe_target_health(TargetGroupArn=resource_id).get(
            "TargetHealthDescriptions"
        )
        if not isinstance(targets, list) or targets:
            raise ValueError("Target group must be confirmed empty before deletion.")

    def delete(self, session, resource_id: str) -> None:
        self.ensure_deletable(session, resource_id)
        self.client(session).delete_target_group(TargetGroupArn=resource_id)
