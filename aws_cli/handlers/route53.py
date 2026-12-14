"""Route 53 global resources and regional Resolver endpoints."""

import ipaddress
import json
import re
from time import monotonic, sleep

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency
from .vpc import SecurityGroupHandler, _tags

_RETRIES = Config(retries={"total_max_attempts": 1})
_ZONE_NOT_FOUND = "NoSuchHostedZone"
_HEALTH_CHECK_NOT_FOUND = "NoSuchHealthCheck"
_RESOLVER_NOT_FOUND = "ResourceNotFoundException"
_ZONE_RESOURCE_TYPES = {"route53-hosted-zone": "hostedzone",
                        "route53-health-check": "healthcheck"}


def _route53(session):
    return session.client("route53", region_name="us-east-1", config=_RETRIES)


def _dns_name(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("A valid operator-supplied DNS name is required.")
    try:
        normalized = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("A valid operator-supplied DNS name is required.") from exc
    labels = normalized.split(".")
    if len(labels) < 2 or len(normalized) > 253 or any(
            not label or len(label) > 63 or
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
            for label in labels):
        raise ValueError("A fully qualified, operator-supplied DNS name is required.")
    return normalized + "."


def _endpoint(value: str) -> tuple[str, str]:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("An operator-supplied public health-check endpoint is required.")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "FullyQualifiedDomainName", _dns_name(value)
    if not address.is_global:
        raise ValueError("A Route 53 public health check requires a globally routable IP address.")
    return "IPAddress", str(address)


def _identity(value: str) -> dict:
    try:
        result = json.loads(value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Route 53 creation identity is invalid.") from exc
    if not isinstance(result, dict):
        raise ValueError("Route 53 creation identity is invalid.")
    return result


def _wait_change(client, change_id: str) -> None:
    deadline = monotonic() + 300
    while True:
        status = client.get_change(Id=change_id).get("ChangeInfo", {}).get("Status")
        if status == "INSYNC":
            return
        if status != "PENDING":
            raise ValueError("Route 53 change state is unverified.")
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise ValueError("Route 53 change remains pending; use status --recover.")
        sleep(min(2, remaining))


def _change_id(response: dict) -> str:
    change_id = response.get("ChangeInfo", {}).get("Id")
    if not isinstance(change_id, str) or not change_id:
        raise ValueError("Route 53 returned no change ID; outcome remains uncertain.")
    return change_id


def _read_tags(values) -> dict[str, str]:
    if not isinstance(values, list) or any(
            not isinstance(tag, dict) or not isinstance(tag.get("Key"), str) or
            not isinstance(tag.get("Value"), str) for tag in values):
        raise ValueError("Route 53 tags could not be verified.")
    tags = {tag["Key"]: tag["Value"] for tag in values}
    if len(tags) != len(values):
        raise ValueError("Route 53 tags contain duplicate keys.")
    return tags


def validate_health_check(config: dict) -> dict:
    if not isinstance(config, dict) or set(config) != {"endpoint", "type", "port"}:
        raise ValueError("Health checks require an explicit endpoint, type, and port.")
    endpoint_field, endpoint_value = _endpoint(config["endpoint"])
    if config["type"] not in ("HTTP", "HTTPS", "TCP") or type(config["port"]) is not int or \
            not 1 <= config["port"] <= 65535:
        raise ValueError("Health-check type must be HTTP, HTTPS, or TCP and port must be 1-65535.")
    return {"endpoint": endpoint_value, "endpoint_field": endpoint_field,
            "type": config["type"], "port": config["port"]}


def validate_resolver(config: dict) -> dict:
    if not isinstance(config, dict) or set(config) != {"source_cidrs"}:
        raise ValueError("Inbound Resolver endpoints require explicit source CIDRs.")
    cidrs = config["source_cidrs"]
    if not isinstance(cidrs, list) or not cidrs:
        raise ValueError("At least one restrictive, operator-supplied IPv4 source CIDR is required.")
    normalized = []
    for value in cidrs:
        try:
            network = ipaddress.ip_network(value, strict=True)
        except (TypeError, ValueError) as exc:
            raise ValueError("Resolver source CIDRs must be valid IPv4 network addresses.") from exc
        if network.version != 4 or network.prefixlen < 8:
            raise ValueError("Resolver source CIDRs must be IPv4 /8 or more specific; /0 is blocked.")
        normalized.append(str(network))
    if len(set(normalized)) != len(normalized):
        raise ValueError("Resolver source CIDRs must be unique.")
    if len(normalized) > 30:
        raise ValueError("At most 30 Resolver source CIDRs are supported.")
    return {"source_cidrs": sorted(normalized)}


class HostedZoneHandler:
    """Create and manage private hosted zones through the global Route 53 API."""

    kind = "route53-hosted-zone"

    @staticmethod
    def validate_plan_dependencies(kinds: list[str]) -> None:
        if kinds != ["vpc"]:
            raise ValueError("A private hosted zone requires exactly one dedicated VPC.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("A hosted zone requires an explicit domain name.")

    def create_configured(self, session, name: str, tags: dict[str, str],
                          dependencies: dict[str, Dependency], config: dict,
                          caller_reference: str) -> CreatedResource:
        self.validate_plan_dependencies([item.kind for item in dependencies.values()])
        zone_name = _dns_name(config.get("zone_name"))
        vpc = next(iter(dependencies.values()))
        if not vpc.resource_id or not caller_reference:
            raise ValueError("Hosted-zone VPC and creation reference are required.")
        if len(tags) > 10:
            raise ValueError("Route 53 hosted zones support at most 10 tags.")
        response = _route53(session).create_hosted_zone(
            Name=zone_name,
            VPC={"VPCId": vpc.resource_id, "VPCRegion": session.region_name},
            CallerReference=caller_reference,
            HostedZoneConfig={"PrivateZone": True, "Comment": "Managed private hosted zone"},
        )
        zone = response.get("HostedZone", {})
        resource_id = zone.get("Id", "").rsplit("/", 1)[-1]
        if not resource_id or zone.get("CallerReference") != caller_reference or \
                zone.get("Name") != zone_name or zone.get("Config", {}).get("PrivateZone") is not True or \
                response.get("VPC") != {"VPCId": vpc.resource_id, "VPCRegion": session.region_name}:
            return CreatedResource(resource_id, "")
        identity = json.dumps({
            "id": resource_id, "caller_reference": caller_reference,
            "name": zone_name, "private": True,
            "vpc_id": vpc.resource_id, "vpc_region": session.region_name,
        }, sort_keys=True, separators=(",", ":"))
        return CreatedResource(resource_id, identity)

    def _zone(self, session, resource_id: str) -> dict:
        response = _route53(session).get_hosted_zone(Id=resource_id)
        zone = response.get("HostedZone")
        if not isinstance(zone, dict) or zone.get("Id", "").rsplit("/", 1)[-1] != resource_id:
            raise ValueError("The exact tracked hosted zone could not be verified.")
        return {"zone": zone, "vpcs": response.get("VPCs", [])}

    @staticmethod
    def _matches(values: dict, expected: dict, *, allow_unassociated: bool) -> bool:
        vpcs = values["vpcs"]
        zone = values["zone"]
        identity = {
            "id": zone.get("Id", "").rsplit("/", 1)[-1],
            "caller_reference": zone.get("CallerReference"),
            "name": zone.get("Name"),
            "private": zone.get("Config", {}).get("PrivateZone"),
        }
        expected_identity = {key: expected.get(key) for key in identity}
        association = [{"VPCId": expected.get("vpc_id"), "VPCRegion": expected.get("vpc_region")}]
        return identity == expected_identity and (
            vpcs == association or (allow_unassociated and vpcs == [])
        )

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _identity(identity)
        values = self._zone(session, resource_id)
        return expected.get("id") == resource_id and expected.get("private") is True and \
            self._matches(values, expected, allow_unassociated=False)

    def matches_deletion_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _identity(identity)
        values = self._zone(session, resource_id)
        return expected.get("id") == resource_id and expected.get("private") is True and \
            self._matches(values, expected, allow_unassociated=True)

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        response = _route53(session).list_tags_for_resource(
            ResourceType="hostedzone", ResourceId=resource_id)
        return _read_tags(response.get("ResourceTagSet", {}).get("Tags"))

    def initialize_tags(self, session, resource_id: str, tags: dict[str, str]) -> None:
        if len(tags) > 10:
            raise ValueError("Route 53 hosted zones support at most 10 tags.")
        _route53(session).change_tags_for_resource(
            ResourceType="hostedzone", ResourceId=resource_id,
            AddTags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
        )

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        client = _route53(session)
        current = self.read_tags(session, resource_id)
        updated = {key: value for key, value in current.items() if key not in changes}
        updated.update({key: value for key, value in changes.items() if value is not None})
        if len(updated) > 10:
            raise ValueError("Route 53 hosted zones support at most 10 tags.")
        additions = [{"Key": key, "Value": value} for key, value in sorted(changes.items())
                     if value is not None]
        removals = sorted(key for key, value in changes.items() if value is None)
        if additions or removals:
            client.change_tags_for_resource(
                ResourceType="hostedzone", ResourceId=resource_id,
                **({"AddTags": additions} if additions else {}),
                **({"RemoveTagKeys": removals} if removals else {}),
            )

    def _check_deletable(self, session, resource_id: str, expected: dict) -> dict:
        client = _route53(session)
        values = self._zone(session, resource_id)
        if expected.get("private") is not True or not self._matches(values, expected, allow_unassociated=True):
            raise ValueError("Hosted-zone identity or VPC association changed.")
        vpcs = values["vpcs"]
        if vpcs not in ([], [{"VPCId": expected["vpc_id"], "VPCRegion": expected["vpc_region"]}]):
            raise ValueError("Hosted zone has an untracked VPC association; cleanup is blocked.")
        protections = client.list_resource_record_set_protections(HostedZoneId=resource_id)
        if not isinstance(protections.get("ResourceRecordSetProtections"), list) or \
                protections["ResourceRecordSetProtections"] or protections.get("NextToken"):
            raise ValueError("Hosted-zone record protections are enabled; deletion is blocked.")
        records = client.list_resource_record_sets(HostedZoneId=resource_id)
        record_sets = records.get("ResourceRecordSets")
        if records.get("IsTruncated") or not isinstance(record_sets, list) or \
                {item.get("Type") for item in record_sets} != {"SOA", "NS"} or len(record_sets) != 2 or \
                any(item.get("Name") != expected["name"] for item in record_sets):
            raise ValueError("Hosted zone contains non-default records; deletion is blocked.")
        return values

    def delete(self, session, resource_id: str) -> None:
        raise ValueError("Hosted-zone deletion requires its recorded creation identity.")

    def deletion_change_complete(self, session, change_id: str) -> bool:
        status = _route53(session).get_change(Id=change_id).get("ChangeInfo", {}).get("Status")
        if status not in ("PENDING", "INSYNC"):
            raise ValueError("Route 53 change state is unverified.")
        return status == "INSYNC"

    def delete_tracked(self, session, resource: dict, checkpoint) -> None:
        resource_id = resource["id"]
        expected = _identity(resource["creation_identity"])
        client = _route53(session)
        operation = resource.get("route53_delete_operation")
        change_id = resource.get("route53_delete_change_id")
        if change_id and operation == "delete":
            _wait_change(client, change_id)
            if not self.exists(session, resource_id):
                return
            raise ValueError("Hosted-zone delete change synchronized but the zone is still present.")
        self._check_deletable(session, resource_id, expected)
        if operation:
            raise ValueError("Previous hosted-zone deletion outcome is uncertain; investigate before retrying.")
        checkpoint("delete", None)
        change_id = _change_id(client.delete_hosted_zone(Id=resource_id))
        checkpoint("delete", change_id)
        _wait_change(client, change_id)
        if self.exists(session, resource_id):
            raise ValueError("Hosted-zone deletion remains pending; use status --recover.")

    def exists(self, session, resource_id: str) -> bool:
        try:
            self._zone(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == _ZONE_NOT_FOUND:
                return False
            raise
        return True


class HealthCheckHandler:
    """Create only explicitly configured public endpoint health checks."""

    kind = "route53-health-check"

    @staticmethod
    def validate_plan_dependencies(kinds: list[str]) -> None:
        if kinds:
            raise ValueError("A Route 53 health check does not accept dependencies.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("A health check requires an explicit endpoint, type, and port.")

    def create_configured(self, session, name: str, tags: dict[str, str],
                          dependencies: dict[str, Dependency], config: dict,
                          caller_reference: str) -> CreatedResource:
        if dependencies:
            raise ValueError("A health check does not accept dependencies.")
        endpoint = validate_health_check(config)
        if len(tags) > 10:
            raise ValueError("Route 53 health checks support at most 10 tags.")
        health_config = {
            "Type": endpoint["type"],
            endpoint["endpoint_field"]: endpoint["endpoint"],
            "Port": endpoint["port"],
            "RequestInterval": 30,
            "FailureThreshold": 3,
        }
        if endpoint["type"] == "HTTPS" and endpoint["endpoint_field"] == "FullyQualifiedDomainName":
            health_config["EnableSNI"] = True
        response = _route53(session).create_health_check(
            CallerReference=caller_reference, HealthCheckConfig=health_config)
        health = response.get("HealthCheck", {})
        resource_id = health.get("Id")
        if not isinstance(resource_id, str) or not resource_id or \
                health.get("CallerReference") != caller_reference or \
                health.get("HealthCheckConfig") != health_config:
            return CreatedResource(resource_id or "", "")
        identity = json.dumps({
            "id": resource_id, "caller_reference": caller_reference,
            "config": health_config,
        }, sort_keys=True, separators=(",", ":"))
        return CreatedResource(resource_id, identity)

    def _health_check(self, session, resource_id: str) -> dict:
        health = _route53(session).get_health_check(HealthCheckId=resource_id).get("HealthCheck")
        if not isinstance(health, dict) or health.get("Id") != resource_id:
            raise ValueError("The exact tracked health check could not be verified.")
        return health

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _identity(identity)
        health = self._health_check(session, resource_id)
        actual_config = health.get("HealthCheckConfig", {})
        return expected.get("id") == resource_id and \
            health.get("CallerReference") == expected.get("caller_reference") and \
            all(actual_config.get(key) == value for key, value in expected.get("config", {}).items()) and \
            actual_config.get("Disabled") is not True

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        response = _route53(session).list_tags_for_resource(
            ResourceType="healthcheck", ResourceId=resource_id)
        return _read_tags(response.get("ResourceTagSet", {}).get("Tags"))

    def initialize_tags(self, session, resource_id: str, tags: dict[str, str]) -> None:
        if len(tags) > 10:
            raise ValueError("Route 53 health checks support at most 10 tags.")
        _route53(session).change_tags_for_resource(
            ResourceType="healthcheck", ResourceId=resource_id,
            AddTags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
        )

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        client = _route53(session)
        current = self.read_tags(session, resource_id)
        updated = {key: value for key, value in current.items() if key not in changes}
        updated.update({key: value for key, value in changes.items() if value is not None})
        if len(updated) > 10:
            raise ValueError("Route 53 health checks support at most 10 tags.")
        additions = [{"Key": key, "Value": value} for key, value in sorted(changes.items())
                     if value is not None]
        removals = sorted(key for key, value in changes.items() if value is None)
        if additions or removals:
            client.change_tags_for_resource(
                ResourceType="healthcheck", ResourceId=resource_id,
                **({"AddTags": additions} if additions else {}),
                **({"RemoveTagKeys": removals} if removals else {}),
            )

    def delete(self, session, resource_id: str) -> None:
        _route53(session).delete_health_check(HealthCheckId=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        try:
            self._health_check(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == _HEALTH_CHECK_NOT_FOUND:
                return False
            raise
        return True


class ResolverSecurityGroupHandler(SecurityGroupHandler):
    """Internal child allowing inbound DNS only from supplied IPv4 networks."""

    kind = "route53-resolver-security-group"
    id_field = "GroupId"
    describe_operation = "describe_security_groups"
    describe_parameter = "GroupIds"
    collection = "SecurityGroups"
    resource_type = "security-group"
    identity_fields = ("GroupId", "VpcId", "GroupName")
    requires_vpc = True

    @staticmethod
    def permissions(source_cidrs: list[str]) -> list[dict]:
        ranges = [{"CidrIp": cidr} for cidr in source_cidrs]
        return [{
            "IpProtocol": protocol, "FromPort": 53, "ToPort": 53,
            "IpRanges": ranges,
        } for protocol in ("tcp", "udp")]

    def create_for_resolver(self, session, name: str, tags: dict[str, str],
                            dependencies: dict[str, Dependency],
                            source_cidrs: list[str]) -> CreatedResource:
        vpc_id = next(iter(dependencies.values())).resource_id
        response = self.client(session).create_security_group(
            GroupName=name,
            Description="Managed by aws-resource-tool; inbound DNS from configured sources only",
            VpcId=vpc_id,
            TagSpecifications=_tags(tags, self.resource_type, name),
        )
        group_id = response.get("GroupId")
        if not isinstance(group_id, str) or not group_id:
            return CreatedResource("", "")
        identity = json.dumps({
            "id": group_id, "vpc_id": vpc_id, "name": name,
            "source_cidrs": sorted(source_cidrs),
        }, sort_keys=True, separators=(",", ":"))
        return CreatedResource(group_id, identity)

    def _expected_permissions(self, identity: dict) -> list[dict]:
        return self.permissions(identity["source_cidrs"])

    @staticmethod
    def _permissions_match(actual: list[dict], expected: list[dict]) -> bool:
        def normalize(permissions: list[dict]) -> list[str]:
            normalized = []
            for permission in permissions:
                rule = dict(permission)
                for field in ("UserIdGroupPairs", "Ipv6Ranges", "PrefixListIds"):
                    if rule.get(field) == []:
                        rule.pop(field)
                if isinstance(rule.get("IpRanges"), list):
                    rule["IpRanges"] = sorted(rule["IpRanges"], key=lambda item: json.dumps(item, sort_keys=True))
                normalized.append(json.dumps(rule, sort_keys=True))
            return sorted(normalized)
        return normalize(actual) == normalize(expected)

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _identity(identity)
        group = self._resource(session, resource_id)
        if group is None:
            return False
        static_identity = {
            "id": group.get("GroupId"), "vpc_id": group.get("VpcId"),
            "name": group.get("GroupName"),
        }
        return expected.get("id") == resource_id and static_identity == {
            key: expected.get(key) for key in static_identity
        } and group.get("GroupName") != "default" and self._permissions_match(
            group.get("IpPermissions", []), self._expected_permissions(expected)) and \
            not group.get("IpPermissionsEgress")

    def initialize(self, session, resource_id: str, identity: str,
                   dependencies: dict[str, Dependency]) -> None:
        expected = _identity(identity)
        group = self._resource(session, resource_id)
        if group is None or group.get("GroupId") != expected.get("id") or \
                group.get("VpcId") != expected.get("vpc_id") or \
                group.get("GroupName") != expected.get("name") or group.get("GroupName") == "default":
            raise ValueError("Resolver security-group identity changed before initialization.")
        wanted = self._expected_permissions(expected)
        current = group.get("IpPermissions", [])
        if current and not self._permissions_match(current, wanted):
            raise ValueError("Unexpected Resolver security-group ingress prevents initialization.")
        egress = group.get("IpPermissionsEgress", [])
        if egress and not self._default_egress(egress):
            raise ValueError("Unexpected Resolver security-group egress prevents initialization.")
        if current == []:
            self.client(session).authorize_security_group_ingress(
                GroupId=resource_id, IpPermissions=wanted)
        if egress:
            self.client(session).revoke_security_group_egress(
                GroupId=resource_id, IpPermissions=egress)
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Restrictive Resolver security-group rules could not be verified.")

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_security_group(GroupId=resource_id)


class ResolverEndpointHandler:
    """Create inbound Resolver endpoints using the regional API."""

    kind = "route53-resolver-endpoint"

    @staticmethod
    def validate_plan_dependencies(kinds: list[str]) -> None:
        if kinds != ["vpc", "subnet", "subnet", ResolverSecurityGroupHandler.kind]:
            raise ValueError("A Resolver endpoint requires a dedicated VPC, two private subnets, "
                             "and a restrictive security group.")

    @staticmethod
    def client(session):
        return session.client("route53resolver", config=_RETRIES)

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("A Resolver endpoint requires explicit source CIDRs.")

    def create_configured(self, session, name: str, tags: dict[str, str],
                          dependencies: dict[str, Dependency], config: dict,
                          creator_request_id: str) -> CreatedResource:
        validate_resolver(config)
        if len(tags) > 50:
            raise ValueError("Resolver endpoints support at most 50 tags.")
        self.validate_plan_dependencies([item.kind for item in dependencies.values()])
        by_kind = {}
        for item in dependencies.values():
            by_kind.setdefault(item.kind, []).append(item.resource_id)
        if any(len(by_kind.get(kind, [])) != count for kind, count in (
                ("vpc", 1), ("subnet", 2), (ResolverSecurityGroupHandler.kind, 1))) or \
                len(set(by_kind["subnet"])) != 2 or not creator_request_id:
            raise ValueError("Resolver endpoint dependency IDs are incomplete or duplicated.")
        response = self.client(session).create_resolver_endpoint(
            CreatorRequestId=creator_request_id,
            Name=name,
            Direction="INBOUND",
            SecurityGroupIds=by_kind[ResolverSecurityGroupHandler.kind],
            IpAddresses=[{"SubnetId": subnet_id} for subnet_id in by_kind["subnet"]],
            Tags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
        )
        endpoint = response.get("ResolverEndpoint", {})
        resource_id = endpoint.get("Id")
        if not isinstance(resource_id, str) or not resource_id or \
                endpoint.get("CreatorRequestId") != creator_request_id or \
                endpoint.get("HostVPCId") != by_kind["vpc"][0] or \
                endpoint.get("Direction") != "INBOUND" or \
                sorted(endpoint.get("SecurityGroupIds", [])) != \
                sorted(by_kind[ResolverSecurityGroupHandler.kind]) or \
                endpoint.get("IpAddressCount") != 2:
            return CreatedResource(resource_id or "", "")
        identity = json.dumps({
            "id": resource_id, "creator_request_id": creator_request_id,
            "vpc_id": by_kind["vpc"][0],
            "security_group_ids": sorted(by_kind[ResolverSecurityGroupHandler.kind]),
            "subnet_ids": sorted(by_kind["subnet"]),
        }, sort_keys=True, separators=(",", ":"))
        return CreatedResource(resource_id, identity)

    def _endpoint(self, session, resource_id: str) -> dict:
        endpoint = self.client(session).get_resolver_endpoint(
            ResolverEndpointId=resource_id).get("ResolverEndpoint")
        if not isinstance(endpoint, dict) or endpoint.get("Id") != resource_id:
            raise ValueError("The exact tracked Resolver endpoint could not be verified.")
        return endpoint

    def _subnet_ids(self, session, resource_id: str) -> list[str]:
        client = self.client(session)
        addresses = []
        token = None
        while True:
            params = {"ResolverEndpointId": resource_id}
            if token:
                params["NextToken"] = token
            response = client.list_resolver_endpoint_ip_addresses(**params)
            page = response.get("IpAddresses")
            if not isinstance(page, list):
                raise ValueError("Resolver endpoint subnet evidence is incomplete.")
            addresses.extend(page)
            token = response.get("NextToken")
            if not token:
                break
        return sorted(item["SubnetId"] for item in addresses
                      if isinstance(item, dict) and isinstance(item.get("SubnetId"), str))

    def _matches(self, session, resource_id: str, expected: dict, *, deleting: bool) -> bool:
        endpoint = self._endpoint(session, resource_id)
        status = endpoint.get("Status")
        expected_statuses = {"OPERATIONAL", "DELETING"} if deleting else {"OPERATIONAL"}
        common = expected.get("id") == resource_id and \
            endpoint.get("CreatorRequestId") == expected.get("creator_request_id") and \
            endpoint.get("HostVPCId") == expected.get("vpc_id") and \
            endpoint.get("Direction") == "INBOUND" and \
            sorted(endpoint.get("SecurityGroupIds", [])) == expected.get("security_group_ids") and \
            status in expected_statuses
        return common and (deleting or self._subnet_ids(session, resource_id) == expected.get("subnet_ids"))

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        return self._matches(session, resource_id, _identity(identity), deleting=False)

    def matches_deletion_identity(self, session, resource_id: str, identity: str) -> bool:
        return self._matches(session, resource_id, _identity(identity), deleting=True)

    def initialize(self, session, resource_id: str, identity: str,
                   dependencies: dict[str, Dependency]) -> None:
        deadline = monotonic() + 300
        while True:
            endpoint = self._endpoint(session, resource_id)
            status = endpoint.get("Status")
            if status == "OPERATIONAL":
                if not self.matches_identity(session, resource_id, identity):
                    raise ValueError("Resolver endpoint identity or subnet placement changed.")
                return
            if status not in ("CREATING", "UPDATING"):
                raise ValueError(f"Resolver endpoint entered unexpected state {status!r}.")
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise ValueError("Resolver endpoint provisioning remains pending; use status --recover.")
            sleep(min(5, remaining))

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        endpoint = self._endpoint(session, resource_id)
        arn = endpoint.get("Arn")
        if not isinstance(arn, str) or not arn:
            raise ValueError("Resolver endpoint ARN could not be verified for tag access.")
        response = self.client(session).list_tags_for_resource(ResourceArn=arn)
        return _read_tags(response.get("Tags"))

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        endpoint = self._endpoint(session, resource_id)
        arn = endpoint.get("Arn")
        if not isinstance(arn, str) or not arn:
            raise ValueError("Resolver endpoint ARN could not be verified for tag updates.")
        current = self.read_tags(session, resource_id)
        updated = {key: value for key, value in current.items() if key not in changes}
        updated.update({key: value for key, value in changes.items() if value is not None})
        if len(updated) > 50:
            raise ValueError("Resolver endpoints support at most 50 tags.")
        additions = [{"Key": key, "Value": value} for key, value in sorted(changes.items())
                     if value is not None]
        removals = sorted(key for key, value in changes.items() if value is None)
        if removals:
            self.client(session).untag_resource(ResourceArn=arn, TagKeys=removals)
        if additions:
            self.client(session).tag_resource(ResourceArn=arn, Tags=additions)

    def delete(self, session, resource_id: str) -> None:
        endpoint = self._endpoint(session, resource_id)
        if endpoint.get("Status") != "DELETING":
            response = self.client(session).delete_resolver_endpoint(ResolverEndpointId=resource_id)
            deleted = response.get("ResolverEndpoint", {})
            if deleted.get("Id") != resource_id or \
                    deleted.get("CreatorRequestId") != endpoint.get("CreatorRequestId"):
                raise ValueError("Resolver deletion returned an unexpected endpoint; outcome is uncertain.")

    def exists(self, session, resource_id: str) -> bool:
        try:
            self._endpoint(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == _RESOLVER_NOT_FOUND:
                return False
            raise
        return True
