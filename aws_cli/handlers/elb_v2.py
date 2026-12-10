"""Internal Application Load Balancer handler."""

import json
import uuid
from collections import Counter

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency

_RETRIES = Config(retries={"total_max_attempts": 1})
_LISTENER_ACTION = [{
    "Type": "fixed-response",
    "FixedResponseConfig": {
        "StatusCode": "404",
        "ContentType": "text/plain",
        "MessageBody": "Not found",
    },
}]


class ApplicationLoadBalancerHandler:
    """Create an internal ALB with one fixed-response listener and no targets."""

    lb_type = "application"
    dependency_kinds = ("vpc", "subnet", "subnet", "security-group")

    @staticmethod
    def client(session):
        return session.client("elbv2", config=_RETRIES)

    @staticmethod
    def availability_zones(session) -> list[str]:
        response = session.client("ec2", config=_RETRIES).describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )
        zones = sorted({
            item["ZoneName"] for item in response.get("AvailabilityZones", [])
            if isinstance(item, dict) and item.get("RegionName") == session.region_name
            and item.get("ZoneType") == "availability-zone"
            and item.get("OptInStatus") in ("opt-in-not-required", "opted-in")
            and isinstance(item.get("ZoneName"), str) and item["ZoneName"]
        })
        if len(zones) < 2:
            raise ValueError("An Application Load Balancer requires two available standard Availability Zones.")
        return zones[:2]

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if Counter(kinds) != Counter(self.dependency_kinds):
            raise ValueError("An Application Load Balancer requires one VPC, two subnets, and one security group.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        kinds = Counter(item.kind for item in dependencies.values())
        if kinds != Counter(self.dependency_kinds):
            raise ValueError("A load balancer requires dedicated managed dependencies.")
        values = list(dependencies.values())
        vpc_ids = {item.resource_id for item in values if item.kind == "vpc"}
        subnet_ids = [item.resource_id for item in values if item.kind == "subnet"]
        security_groups = [item.resource_id for item in values if item.kind == "security-group"]
        if len(vpc_ids) != 1 or any(not item for item in vpc_ids) or \
                len(set(subnet_ids)) != 2 or any(not item for item in subnet_ids) or \
                len(set(security_groups)) != 1 or any(not item for item in security_groups):
            raise ValueError("Application Load Balancer dependencies must be unique.")
        actual_name = f"ar{uuid.uuid4().hex[:30]}"
        response = self.client(session).create_load_balancer(
            Name=actual_name,
            Type=self.lb_type,
            Scheme="internal",
            IpAddressType="ipv4",
            Subnets=subnet_ids,
            SecurityGroups=security_groups,
            Tags=[{"Key": key, "Value": value} for key, value in
                  sorted({**tags, "Name": actual_name}.items())],
        )
        load_balancers = response.get("LoadBalancers")
        if not isinstance(load_balancers, list) or len(load_balancers) != 1:
            return CreatedResource("", "")
        load_balancer = load_balancers[0]
        resource_id = load_balancer.get("LoadBalancerArn")
        created = load_balancer.get("CreatedTime")
        if not isinstance(resource_id, str) or not resource_id:
            return CreatedResource("", "")
        zones = load_balancer.get("AvailabilityZones")
        if created is None or load_balancer.get("LoadBalancerName") != actual_name or \
                load_balancer.get("Type") != self.lb_type or load_balancer.get("Scheme") != "internal" or \
                load_balancer.get("IpAddressType") != "ipv4" or \
                load_balancer.get("VpcId") not in vpc_ids or \
                set(load_balancer.get("SecurityGroups", [])) != set(security_groups) or \
                not isinstance(zones, list) or any(not isinstance(item, dict) for item in zones) or \
                {item.get("SubnetId") for item in zones} != set(subnet_ids):
            return CreatedResource(resource_id, "")
        identity = self._base_identity(load_balancer)
        return CreatedResource(resource_id, identity)

    @staticmethod
    def _time(value) -> str:
        return value.isoformat() if hasattr(value, "isoformat") else str(value)

    @classmethod
    def _base_identity(cls, load_balancer: dict) -> str:
        zones = load_balancer.get("AvailabilityZones", [])
        identity = {
            "LoadBalancerArn": load_balancer.get("LoadBalancerArn"),
            "LoadBalancerName": load_balancer.get("LoadBalancerName"),
            "CreatedTime": cls._time(load_balancer.get("CreatedTime")),
            "DNSName": load_balancer.get("DNSName"),
            "CanonicalHostedZoneId": load_balancer.get("CanonicalHostedZoneId"),
            "VpcId": load_balancer.get("VpcId"),
            "AvailabilityZoneSubnets": sorted(
                item.get("SubnetId") for item in zones if isinstance(item, dict)
            ),
            "SecurityGroups": sorted(load_balancer.get("SecurityGroups", [])),
            "Scheme": load_balancer.get("Scheme"),
            "Type": load_balancer.get("Type"),
            "IpAddressType": load_balancer.get("IpAddressType"),
        }
        return json.dumps(identity, sort_keys=True, separators=(",", ":"))

    def _load_balancer(self, session, resource_id: str) -> dict | None:
        response = self.client(session).describe_load_balancers(LoadBalancerArns=[resource_id])
        values = response.get("LoadBalancers", [])
        if not values:
            return None
        if len(values) != 1 or values[0].get("LoadBalancerArn") != resource_id:
            raise ValueError("The exact tracked Application Load Balancer could not be verified.")
        return values[0]

    def state(self, session, resource_id: str) -> str:
        load_balancer = self._load_balancer(session, resource_id)
        if load_balancer is None:
            raise ValueError("The tracked Application Load Balancer is absent.")
        state = load_balancer.get("State")
        if not isinstance(state, dict) or not isinstance(state.get("Code"), str):
            raise ValueError("Application Load Balancer provisioning state is unverified.")
        return state["Code"]

    def exists(self, session, resource_id: str) -> bool:
        try:
            return self._load_balancer(session, resource_id) is not None
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "LoadBalancerNotFound":
                return False
            raise

    def _base_matches(self, session, resource_id: str, expected: dict) -> bool:
        load_balancer = self._load_balancer(session, resource_id)
        if load_balancer is None:
            return False
        try:
            actual = json.loads(self._base_identity(load_balancer))
        except (TypeError, json.JSONDecodeError):
            return False
        allowed_states = {"provisioning", "active", "active_impaired", "deleting"}
        state = load_balancer.get("State", {}).get("Code")
        return actual == {key: expected.get(key) for key in actual} and \
            expected.get("LoadBalancerArn") == resource_id and state in allowed_states

    def _listeners(self, session, resource_id: str) -> list[dict]:
        response = self.client(session).describe_listeners(LoadBalancerArn=resource_id)
        if response.get("NextMarker"):
            raise ValueError("Application Load Balancer listener listing is incomplete.")
        listeners = response.get("Listeners")
        if not isinstance(listeners, list):
            raise ValueError("Application Load Balancer listeners could not be verified.")
        return listeners

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or not self._base_matches(session, resource_id, expected):
            return False
        listener_arn = expected.get("ListenerArn")
        listeners = self._listeners(session, resource_id)
        if not isinstance(listener_arn, str) or not listener_arn:
            return not listeners
        if len(listeners) != 1 or not self._listener_matches(listeners[0], expected):
            return False
        if self.lb_type == "application":
            rules = self._rules(session, listener_arn)
            return len(rules) == 1 and rules[0].get("IsDefault") is True and \
                rules[0].get("RuleArn") == expected.get("DefaultRuleArn") and \
                bool(expected.get("DefaultRuleArn")) and \
                self._listener_matches({**listeners[0], "DefaultActions": rules[0].get("Actions")}, expected)
        return True

    def _rules(self, session, listener_arn: str) -> list[dict]:
        response = self.client(session).describe_rules(ListenerArn=listener_arn)
        rules = response.get("Rules")
        if response.get("NextMarker") or not isinstance(rules, list) or \
                any(not isinstance(rule, dict) for rule in rules):
            raise ValueError("Application Load Balancer rules could not be verified.")
        return rules

    def matches_creation_identity(self, session, resource_id: str, identity: str) -> bool:
        return self.matches_identity(session, resource_id, identity)

    def matches_deletion_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        return isinstance(expected, dict) and self._base_matches(session, resource_id, expected)

    @staticmethod
    def _listener_matches(listener: dict, expected: dict) -> bool:
        actions = listener.get("DefaultActions")
        if not isinstance(actions, list) or len(actions) != 1 or not isinstance(actions[0], dict):
            return False
        action = actions[0]
        fixed_response = action.get("FixedResponseConfig")
        expected_response = _LISTENER_ACTION[0]["FixedResponseConfig"]
        return listener.get("ListenerArn") == expected.get("ListenerArn") and \
            listener.get("LoadBalancerArn") == expected.get("LoadBalancerArn") and \
            listener.get("Protocol") == expected.get("ListenerProtocol") == "HTTP" and \
            listener.get("Port") == expected.get("ListenerPort") and \
            action.get("Type") == "fixed-response" and isinstance(fixed_response, dict) and \
            all(fixed_response.get(key) == value for key, value in expected_response.items())

    def initialize_bundle(self, session, resource_id: str, identity: str, listener_port: int,
                          tags: dict[str, str], checkpoint) -> None:
        if not isinstance(listener_port, int) or not 1 <= listener_port <= 65535:
            raise ValueError("A valid explicit HTTP listener port is required.")
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Application Load Balancer identity changed before listener creation.")
        checkpoint("LISTENER_PENDING", identity)
        response = self.client(session).create_listener(
            LoadBalancerArn=resource_id,
            Protocol="HTTP",
            Port=listener_port,
            DefaultActions=_LISTENER_ACTION,
            Tags=[{"Key": key, "Value": value} for key, value in
                  sorted({**tags, "Name": json.loads(identity)["LoadBalancerName"]}.items())],
        )
        listeners = response.get("Listeners")
        if not isinstance(listeners, list) or len(listeners) != 1 or \
                not isinstance(listeners[0].get("ListenerArn"), str):
            raise ValueError("Listener creation returned no reliable identity; outcome remains uncertain.")
        updated = json.loads(identity)
        updated.update({
            "ListenerArn": listeners[0]["ListenerArn"],
            "ListenerProtocol": "HTTP",
            "ListenerPort": listener_port,
        })
        identity = json.dumps(updated, sort_keys=True, separators=(",", ":"))
        checkpoint("LISTENER_ACKNOWLEDGED", identity)
        rules = self._rules(session, updated["ListenerArn"])
        if len(rules) != 1 or rules[0].get("IsDefault") is not True or \
                not isinstance(rules[0].get("RuleArn"), str) or not rules[0]["RuleArn"]:
            raise ValueError("The default listener rule could not be verified.")
        updated["DefaultRuleArn"] = rules[0]["RuleArn"]
        identity = json.dumps(updated, sort_keys=True, separators=(",", ":"))
        checkpoint("LISTENER_ACKNOWLEDGED", identity)
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Application Load Balancer listener identity could not be verified.")

    def _tag_sets(self, session, resource_id: str) -> tuple[list[str], dict[str, dict[str, str]]]:
        listeners = self._listeners(session, resource_id)
        if len(listeners) > 1:
            raise ValueError("Unexpected listener prevents safe Application Load Balancer tagging.")
        arns = [resource_id]
        if listeners:
            listener_arn = listeners[0].get("ListenerArn")
            if not isinstance(listener_arn, str) or not listener_arn:
                raise ValueError("Application Load Balancer listener identity is missing.")
            arns.append(listener_arn)
        response = self.client(session).describe_tags(ResourceArns=arns)
        descriptions = response.get("TagDescriptions")
        if not isinstance(descriptions, list) or len(descriptions) != len(arns):
            raise ValueError("Application Load Balancer tags could not be verified.")
        tag_sets = {}
        for item in descriptions:
            if not isinstance(item, dict) or item.get("ResourceArn") not in arns:
                raise ValueError("Unexpected tagged resource returned for the Application Load Balancer.")
            values = item.get("Tags")
            if not isinstance(values, list) or any(
                    not isinstance(tag, dict) or not isinstance(tag.get("Key"), str)
                    or not isinstance(tag.get("Value"), str) for tag in values):
                raise ValueError("Application Load Balancer tags could not be verified.")
            tag_sets[item["ResourceArn"]] = {tag["Key"]: tag["Value"] for tag in values}
        if resource_id not in tag_sets or len(tag_sets) != len(arns):
            raise ValueError("Application Load Balancer tags could not be verified.")
        return arns, tag_sets

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        """Return tags with identical values on the load balancer and listener."""
        _, tag_sets = self._tag_sets(session, resource_id)
        return {key: value for key, value in tag_sets[resource_id].items()
                if all(tags.get(key) == value for tags in tag_sets.values())}

    def tag_changes_match(self, session, resource_id: str, identity: str,
                          changes: dict[str, str | None]) -> bool:
        expected = json.loads(identity)
        listener_arn = expected.get("ListenerArn") if isinstance(expected, dict) else None
        _, tag_sets = self._tag_sets(session, resource_id)
        return isinstance(listener_arn, str) and listener_arn in tag_sets and len(tag_sets) == 2 and all(
            all(key not in tags if value is None else tags.get(key) == value
                for key, value in changes.items())
            for tags in tag_sets.values()
        )

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        client = self.client(session)
        arns, _ = self._tag_sets(session, resource_id)
        additions = [{"Key": key, "Value": value} for key, value in changes.items()
                     if value is not None]
        removals = [key for key, value in changes.items() if value is None]
        for arn in arns:
            if additions:
                client.add_tags(ResourceArns=[arn], Tags=additions)
            if removals:
                client.remove_tags(ResourceArns=[arn], TagKeys=removals)

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_load_balancer(LoadBalancerArn=resource_id)


class NetworkLoadBalancerHandler(ApplicationLoadBalancerHandler):
    """Create an internal NLB forwarding to one empty managed target group."""

    lb_type = "network"
    dependency_kinds = ("vpc", "subnet", "subnet", "security-group", "elb-v2-target-group")

    @staticmethod
    def _listener_matches(listener: dict, expected: dict) -> bool:
        actions = listener.get("DefaultActions")
        if not isinstance(actions, list) or len(actions) != 1 or not isinstance(actions[0], dict):
            return False
        forward = actions[0].get("ForwardConfig")
        if forward is not None:
            stickiness = forward.get("TargetGroupStickinessConfig", {}) if isinstance(forward, dict) else None
            if not isinstance(forward, dict) or not isinstance(forward.get("TargetGroups"), list) or \
                    len(forward["TargetGroups"]) != 1 or not isinstance(forward["TargetGroups"][0], dict) or \
                    forward["TargetGroups"][0].get("TargetGroupArn") != expected.get("TargetGroupArn") or \
                    not isinstance(stickiness, dict) or stickiness.get("Enabled") is True:
                return False
        return listener.get("ListenerArn") == expected.get("ListenerArn") and \
            listener.get("LoadBalancerArn") == expected.get("LoadBalancerArn") and \
            listener.get("Protocol") == expected.get("ListenerProtocol") == "TCP" and \
            listener.get("Port") == expected.get("ListenerPort") and \
            actions[0].get("Type") == "forward" and \
            actions[0].get("TargetGroupArn") == expected.get("TargetGroupArn")

    def initialize_bundle(self, session, resource_id: str, identity: str, listener_port: int,
                          tags: dict[str, str], checkpoint, target_group_arn: str) -> None:
        if type(listener_port) is not int or not 1 <= listener_port <= 65535 or \
                not isinstance(target_group_arn, str) or not target_group_arn:
            raise ValueError("A valid explicit TCP listener port and tracked target group are required.")
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Network Load Balancer identity changed before listener creation.")
        checkpoint("LISTENER_PENDING", identity)
        response = self.client(session).create_listener(
            LoadBalancerArn=resource_id, Protocol="TCP", Port=listener_port,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": target_group_arn}],
            Tags=[{"Key": key, "Value": value} for key, value in
                  sorted({**tags, "Name": json.loads(identity)["LoadBalancerName"]}.items())],
        )
        listeners = response.get("Listeners")
        if not isinstance(listeners, list) or len(listeners) != 1 or \
                not isinstance(listeners[0].get("ListenerArn"), str) or not listeners[0]["ListenerArn"]:
            raise ValueError("Listener creation returned no reliable identity; outcome remains uncertain.")
        updated = json.loads(identity)
        updated.update(ListenerArn=listeners[0]["ListenerArn"], ListenerProtocol="TCP",
                       ListenerPort=listener_port, TargetGroupArn=target_group_arn)
        identity = json.dumps(updated, sort_keys=True, separators=(",", ":"))
        checkpoint("LISTENER_ACKNOWLEDGED", identity)
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Network Load Balancer listener identity could not be verified.")
