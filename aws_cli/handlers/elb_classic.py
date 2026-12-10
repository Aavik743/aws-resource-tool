"""Best-effort internal Classic Load Balancer lifecycle."""

import json
import re
from collections import Counter

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency

_RETRIES = Config(retries={"total_max_attempts": 1})


class ClassicLoadBalancerHandler:
    @staticmethod
    def client(session):
        return session.client("elb", config=_RETRIES)

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if Counter(kinds) != Counter(["vpc", "subnet", "subnet", "security-group"]):
            raise ValueError("A Classic Load Balancer requires a dedicated VPC, two subnets and a security group.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("A Classic Load Balancer requires an explicit listener port.")

    def create_with_port(self, session, name: str, tags: dict[str, str],
                         dependencies: dict[str, Dependency], port: int) -> CreatedResource:
        values = list(dependencies.values())
        self.validate_plan_dependencies([item.kind for item in values])
        vpc = [item.resource_id for item in values if item.kind == "vpc"]
        subnets = [item.resource_id for item in values if item.kind == "subnet"]
        groups = [item.resource_id for item in values if item.kind == "security-group"]
        if not re.fullmatch(r"cl[0-9a-f]{30}", name) or type(port) is not int or \
                not 1 <= port <= 65535 or not vpc[0] or len(set(subnets)) != 2 or \
                any(not item for item in subnets + groups):
            raise ValueError("Classic Load Balancer name, listener or network dependencies are invalid.")
        listener = {"Protocol": "TCP", "LoadBalancerPort": port,
                    "InstanceProtocol": "TCP", "InstancePort": port}
        response = self.client(session).create_load_balancer(
            LoadBalancerName=name, Scheme="internal", Subnets=subnets, SecurityGroups=groups,
            Listeners=[listener],
            Tags=[{"Key": key, "Value": value} for key, value in sorted({**tags, "Name": name}.items())],
        )
        dns = response.get("DNSName")
        if not isinstance(dns, str) or not dns:
            return CreatedResource(name, "")
        identity = {"LoadBalancerName": name, "DNSName": dns, "VPCId": vpc[0],
                    "Subnets": sorted(subnets), "SecurityGroups": sorted(groups),
                    "Scheme": "internal", "Listener": listener}
        return CreatedResource(name, json.dumps(identity, sort_keys=True, separators=(",", ":")))

    def _description(self, session, resource_id: str) -> dict | None:
        response = self.client(session).describe_load_balancers(LoadBalancerNames=[resource_id])
        values = response.get("LoadBalancerDescriptions")
        if response.get("NextMarker") or not isinstance(values, list):
            raise ValueError("Classic Load Balancer description is incomplete.")
        if not values:
            return None
        if len(values) != 1 or not isinstance(values[0], dict) or values[0].get("LoadBalancerName") != resource_id:
            raise ValueError("The exact tracked Classic Load Balancer could not be verified.")
        return values[0]

    @staticmethod
    def _matches(description: dict, expected: dict) -> bool:
        if any(description.get(key) != expected.get(key)
               for key in ("LoadBalancerName", "DNSName", "VPCId", "Scheme")):
            return False
        for key in ("Subnets", "SecurityGroups"):
            values = description.get(key)
            if not isinstance(values, list) or sorted(values) != expected.get(key):
                return False
        if not isinstance(description.get("Instances"), list) or description["Instances"]:
            return False
        listeners = description.get("ListenerDescriptions")
        if not isinstance(listeners, list) or len(listeners) != 1 or not isinstance(listeners[0], dict):
            return False
        listener = listeners[0].get("Listener")
        if not isinstance(listener, dict) or listener != expected.get("Listener") or \
                listeners[0].get("PolicyNames") != []:
            return False
        policies = description.get("Policies")
        if not isinstance(policies, dict) or any(
                not isinstance(policies.get(key), list) or policies[key]
                for key in ("AppCookieStickinessPolicies", "LBCookieStickinessPolicies", "OtherPolicies")):
            return False
        return True

    def capture_identity(self, session, resource_id: str, identity: str) -> str:
        expected = json.loads(identity)
        if not isinstance(expected, dict) or expected.get("LoadBalancerName") != resource_id:
            raise ValueError("Classic Load Balancer creation evidence is invalid.")
        description = self._description(session, resource_id)
        if description is None or not self._matches(description, expected):
            raise ValueError("Classic Load Balancer creation identity or configuration is unverified.")
        created = description.get("CreatedTime")
        if created is None or not hasattr(created, "isoformat"):
            raise ValueError("Classic Load Balancer creation timestamp is missing.")
        expected["CreatedTime"] = created.isoformat()
        return json.dumps(expected, sort_keys=True, separators=(",", ":"))

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or expected.get("LoadBalancerName") != resource_id or \
                not isinstance(expected.get("CreatedTime"), str) or not expected["CreatedTime"]:
            return False
        description = self._description(session, resource_id)
        created = description.get("CreatedTime") if description is not None else None
        return description is not None and hasattr(created, "isoformat") and \
            created.isoformat() == expected["CreatedTime"] and self._matches(description, expected)

    def exists(self, session, resource_id: str) -> bool:
        try:
            return self._description(session, resource_id) is not None
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "LoadBalancerNotFound":
                return False
            raise

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        values = self.client(session).describe_tags(LoadBalancerNames=[resource_id]).get("TagDescriptions")
        if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict) or \
                values[0].get("LoadBalancerName") != resource_id or not isinstance(values[0].get("Tags"), list):
            raise ValueError("Classic Load Balancer tags could not be verified.")
        tags = values[0]["Tags"]
        if any(not isinstance(item, dict) or not isinstance(item.get("Key"), str) or
               not isinstance(item.get("Value"), str) for item in tags):
            raise ValueError("Classic Load Balancer tags could not be verified.")
        return {item["Key"]: item["Value"] for item in tags}

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        additions = [{"Key": key, "Value": value} for key, value in changes.items() if value is not None]
        removals = [{"Key": key} for key, value in changes.items() if value is None]
        if additions:
            self.client(session).add_tags(LoadBalancerNames=[resource_id], Tags=additions)
        if removals:
            self.client(session).remove_tags(LoadBalancerNames=[resource_id], Tags=removals)

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_load_balancer(LoadBalancerName=resource_id)
