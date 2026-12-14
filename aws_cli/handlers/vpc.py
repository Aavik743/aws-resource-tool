"""VPC and private-network resource handlers."""

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency

_RETRIES = Config(retries={"total_max_attempts": 1})
_NOT_FOUND = {
    "vpc": "InvalidVpcID.NotFound",
    "dhcp-options": "InvalidDhcpOptionID.NotFound",
    "subnet": "InvalidSubnetID.NotFound",
    "security-group": "InvalidGroup.NotFound",
    "route53-resolver-security-group": "InvalidGroup.NotFound",
    "internet-gateway": "InvalidInternetGatewayID.NotFound",
    "network-acl": "InvalidNetworkAclID.NotFound",
    "route-table": "InvalidRouteTableID.NotFound",
    "public-internet-gateway": "InvalidInternetGatewayID.NotFound",
    "public-route-table": "InvalidRouteTableID.NotFound",
}


def _tags(tags: dict[str, str], resource_type: str, name: str) -> list[dict]:
    resource_tags = {**tags, "Name": name}
    return [{
        "ResourceType": resource_type,
        "Tags": [{"Key": key, "Value": value} for key, value in sorted(resource_tags.items())],
    }]


def _vpc_dependency(dependencies: dict[str, Dependency]) -> str:
    items = list(dependencies.values())
    if len(items) != 1 or items[0].kind != "vpc" or not items[0].resource_id:
        raise ValueError("This resource requires exactly one tracked, tool-created VPC dependency.")
    return items[0].resource_id


class EC2ResourceHandler:
    kind = ""
    id_field = ""
    describe_operation = ""
    describe_parameter = ""
    collection = ""
    resource_type = ""
    identity_fields: tuple[str, ...] = ()
    requires_vpc = False

    @staticmethod
    def client(session):
        return session.client("ec2", config=_RETRIES)

    def _identity(self, values: dict) -> str:
        return json.dumps(
            {field: values[field] for field in self.identity_fields},
            sort_keys=True,
            separators=(",", ":"),
        )

    def _resource(self, session, resource_id: str) -> dict | None:
        response = getattr(self.client(session), self.describe_operation)(
            **{self.describe_parameter: [resource_id]}
        )
        resources = response.get(self.collection, [])
        if not resources:
            return None
        if len(resources) != 1 or resources[0].get(self.id_field) != resource_id:
            raise ValueError("The exact tracked EC2 resource could not be verified.")
        return resources[0]

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise NotImplementedError

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        expected = ["vpc"] if self.requires_vpc else []
        if kinds != expected:
            requirement = "exactly one VPC" if self.requires_vpc else "no"
            raise ValueError(f"{self.kind} requires {requirement} dependency in the creation plan.")

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        resource = self._resource(session, resource_id)
        return resource is not None and expected == {
            field: resource.get(field) for field in self.identity_fields
        } and self._safe_state(resource)

    def _safe_state(self, resource: dict) -> bool:
        return True

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        resource = self._resource(session, resource_id)
        if resource is None:
            raise ValueError("The tracked EC2 resource is absent.")
        return {tag["Key"]: tag["Value"] for tag in resource.get("Tags", [])}

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        client = self.client(session)
        additions = [{"Key": key, "Value": value} for key, value in changes.items()
                     if value is not None]
        removals = [{"Key": key} for key, value in changes.items() if value is None]
        if additions:
            client.create_tags(Resources=[resource_id], Tags=additions)
        if removals:
            client.delete_tags(Resources=[resource_id], Tags=removals)

    def delete(self, session, resource_id: str) -> None:
        raise NotImplementedError

    def exists(self, session, resource_id: str) -> bool:
        try:
            return self._resource(session, resource_id) is not None
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == _NOT_FOUND[self.kind]:
                return False
            raise


class VPCHandler(EC2ResourceHandler):
    kind = "vpc"
    id_field = "VpcId"
    describe_operation = "describe_vpcs"
    describe_parameter = "VpcIds"
    collection = "Vpcs"
    resource_type = "vpc"
    identity_fields = ("VpcId", "CidrBlock", "IsDefault")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("A VPC does not accept dependencies.")
        response = self.client(session).create_vpc(
            CidrBlock="10.0.0.0/16",
            TagSpecifications=_tags(tags, self.resource_type, name),
        )
        vpc = response["Vpc"]
        resource_id = vpc["VpcId"]
        identity = self._identity({
            "VpcId": resource_id, "CidrBlock": "10.0.0.0/16", "IsDefault": False,
        })
        return CreatedResource(resource_id, identity)

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_vpc(VpcId=resource_id)

    def _safe_state(self, resource: dict) -> bool:
        return resource.get("IsDefault") is False and resource.get("State") == "available"


class DhcpOptionsHandler(EC2ResourceHandler):
    kind = "dhcp-options"
    id_field = "DhcpOptionsId"
    describe_operation = "describe_dhcp_options"
    describe_parameter = "DhcpOptionsIds"
    collection = "DhcpOptions"
    resource_type = "dhcp-options"
    requires_vpc = True

    def _vpc(self, session, vpc_id: str) -> dict:
        vpc = VPCHandler()._resource(session, vpc_id)
        if vpc is None or not VPCHandler()._safe_state(vpc):
            raise ValueError("The tracked VPC is absent, default, or not available.")
        if not vpc.get("DhcpOptionsId"):
            raise ValueError("The VPC's current DHCP association is missing.")
        return vpc

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        vpc_id = _vpc_dependency(dependencies)
        previous = self._vpc(session, vpc_id)["DhcpOptionsId"]
        response = self.client(session).create_dhcp_options(
            DhcpConfigurations=[{"Key": "domain-name-servers", "Values": ["AmazonProvidedDNS"]}],
            TagSpecifications=_tags(tags, self.resource_type, name),
        )
        resource_id = response["DhcpOptions"]["DhcpOptionsId"]
        return CreatedResource(resource_id, json.dumps({
            "DhcpOptionsId": resource_id, "VpcId": vpc_id, "PreviousDhcpOptionsId": previous,
        }, sort_keys=True, separators=(",", ":")))

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or expected.get("DhcpOptionsId") != resource_id or \
                not expected.get("VpcId") or not expected.get("PreviousDhcpOptionsId") or \
                expected["PreviousDhcpOptionsId"] == resource_id:
            return False
        resource = self._resource(session, resource_id)
        if resource is None:
            return False
        configurations = resource.get("DhcpConfigurations", [])
        return len(configurations) == 1 and configurations[0].get("Key") == "domain-name-servers" and \
            configurations[0].get("Values") == [{"Value": "AmazonProvidedDNS"}]

    def association(self, session, resource_id: str, identity: str,
                    dependencies: dict[str, Dependency]) -> tuple[str, str, str]:
        expected = json.loads(identity)
        vpc_id = _vpc_dependency(dependencies)
        if expected.get("DhcpOptionsId") != resource_id or expected.get("VpcId") != vpc_id:
            raise ValueError("DHCP options do not match the tracked VPC.")
        previous = expected.get("PreviousDhcpOptionsId")
        if not isinstance(previous, str) or not previous or previous == resource_id:
            raise ValueError("The previous DHCP association is invalid.")
        return vpc_id, previous, self._vpc(session, vpc_id)["DhcpOptionsId"]

    def initialize(self, session, resource_id: str, identity: str,
                   dependencies: dict[str, Dependency]) -> None:
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("DHCP options identity changed before association.")
        vpc_id, previous, current = self.association(session, resource_id, identity, dependencies)
        if current != previous:
            raise ValueError("The VPC DHCP association changed before initialization.")
        self.client(session).associate_dhcp_options(DhcpOptionsId=resource_id, VpcId=vpc_id)
        if self.association(session, resource_id, identity, dependencies)[2] != resource_id:
            raise ValueError("DHCP association is not yet verified.")

    def restore(self, session, resource_id: str, identity: str,
                dependencies: dict[str, Dependency]) -> None:
        vpc_id, previous, current = self.association(session, resource_id, identity, dependencies)
        if current == previous:
            return
        if current != resource_id:
            raise ValueError("The VPC DHCP association changed; refusing restoration.")
        if self._resource(session, previous) is None:
            raise ValueError("The previous DHCP options are absent; refusing restoration.")
        self.client(session).associate_dhcp_options(DhcpOptionsId=previous, VpcId=vpc_id)
        if self.association(session, resource_id, identity, dependencies)[2] != previous:
            raise ValueError("DHCP restoration is not yet verified.")

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_dhcp_options(DhcpOptionsId=resource_id)


class SubnetHandler(EC2ResourceHandler):
    kind = "subnet"
    id_field = "SubnetId"
    describe_operation = "describe_subnets"
    describe_parameter = "SubnetIds"
    collection = "Subnets"
    resource_type = "subnet"
    identity_fields = ("SubnetId", "VpcId", "CidrBlock", "MapPublicIpOnLaunch")
    requires_vpc = True

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        return self._create(session, name, tags, dependencies)

    def create_in_zone(self, session, name: str, tags: dict[str, str],
                       dependencies: dict[str, Dependency], zone: str,
                       cidr_block: str = "10.0.1.0/24") -> CreatedResource:
        if not isinstance(zone, str) or not zone:
            raise ValueError("An availability zone is required for the instance subnet.")
        return self._create(session, name, tags, dependencies, zone, cidr_block)

    def _create(self, session, name: str, tags: dict[str, str],
                dependencies: dict[str, Dependency], zone: str | None = None,
                cidr_block: str = "10.0.1.0/24") -> CreatedResource:
        vpc_id = _vpc_dependency(dependencies)
        params = {"VpcId": vpc_id, "CidrBlock": cidr_block,
                  "TagSpecifications": _tags(tags, self.resource_type, name)}
        if zone is not None:
            params["AvailabilityZone"] = zone
        response = self.client(session).create_subnet(**params)
        subnet = response["Subnet"]
        resource_id = subnet["SubnetId"]
        identity = self._identity({
            "SubnetId": resource_id, "VpcId": vpc_id, "CidrBlock": cidr_block,
            "MapPublicIpOnLaunch": False,
        })
        return CreatedResource(resource_id, identity)

    def verify_zone(self, session, resource_id: str, zone: str) -> None:
        subnet = self._resource(session, resource_id)
        if subnet is None or subnet.get("AvailabilityZone") != zone:
            raise ValueError("The instance subnet Availability Zone could not be verified.")

    def initialize(self, session, resource_id: str, identity: str,
                   dependencies: dict[str, Dependency]) -> None:
        subnet = self._resource(session, resource_id)
        if subnet is None:
            raise ValueError("The newly created subnet is absent.")
        if subnet.get("State") != "available":
            raise ValueError("The newly created subnet is not yet available.")
        expected = json.loads(identity)
        immutable = ("SubnetId", "VpcId", "CidrBlock")
        if any(expected.get(field) != subnet.get(field) for field in immutable):
            raise ValueError("Subnet identity changed before private-network initialization.")
        if subnet.get("MapPublicIpOnLaunch") is not False:
            self.client(session).modify_subnet_attribute(
                SubnetId=resource_id, MapPublicIpOnLaunch={"Value": False}
            )
        subnet = self._resource(session, resource_id)
        if subnet is None or subnet.get("MapPublicIpOnLaunch") is not False:
            raise ValueError("Private subnet configuration could not be verified.")

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_subnet(SubnetId=resource_id)

    def _safe_state(self, resource: dict) -> bool:
        return resource.get("State") == "available" and \
            resource.get("MapPublicIpOnLaunch") is False


class SecurityGroupHandler(EC2ResourceHandler):
    kind = "security-group"
    id_field = "GroupId"
    describe_operation = "describe_security_groups"
    describe_parameter = "GroupIds"
    collection = "SecurityGroups"
    resource_type = "security-group"
    identity_fields = ("GroupId", "VpcId", "GroupName")
    requires_vpc = True

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        vpc_id = _vpc_dependency(dependencies)
        response = self.client(session).create_security_group(
            GroupName=name,
            Description="Managed by aws-resource-tool; no ingress or egress",
            VpcId=vpc_id,
            TagSpecifications=_tags(tags, self.resource_type, name),
        )
        group_id = response["GroupId"]
        identity = self._identity({
            "GroupId": group_id, "VpcId": vpc_id, "GroupName": name,
        })
        return CreatedResource(group_id, identity)

    def initialize(self, session, resource_id: str, identity: str,
                   dependencies: dict[str, Dependency]) -> None:
        group = self._resource(session, resource_id)
        if group is None:
            raise ValueError("The newly created security group is absent.")
        if group.get("GroupName") == "default":
            raise ValueError("The default security group cannot be initialized.")
        expected = json.loads(identity)
        if expected != {field: group.get(field) for field in self.identity_fields}:
            raise ValueError("Security-group identity changed before initialization.")
        if group.get("IpPermissions"):
            raise ValueError("Unexpected ingress rules prevent safe security-group initialization.")
        egress = group.get("IpPermissionsEgress", [])
        if egress:
            if not self._default_egress(egress):
                raise ValueError("Unexpected egress rules prevent safe security-group initialization.")
            self.client(session).revoke_security_group_egress(
                GroupId=resource_id, IpPermissions=egress
            )
        group = self._resource(session, resource_id)
        if group is None or group.get("IpPermissions") or group.get("IpPermissionsEgress"):
            raise ValueError("Security-group rule removal could not be verified.")

    @staticmethod
    def _default_egress(permissions: list[dict]) -> bool:
        if len(permissions) != 1 or permissions[0].get("IpProtocol") != "-1":
            return False
        permission = permissions[0]
        if permission.get("UserIdGroupPairs") or permission.get("PrefixListIds"):
            return False
        ranges = permission.get("IpRanges", [])
        ipv6_ranges = permission.get("Ipv6Ranges", [])
        return bool(ranges or ipv6_ranges) and all(
            item.get("CidrIp") == "0.0.0.0/0" for item in ranges
        ) and all(item.get("CidrIpv6") == "::/0" for item in ipv6_ranges)

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_security_group(GroupId=resource_id)

    def _safe_state(self, resource: dict) -> bool:
        return resource.get("GroupName") != "default" and \
            not resource.get("IpPermissions") and not resource.get("IpPermissionsEgress")


class InternetGatewayHandler(EC2ResourceHandler):
    kind = "internet-gateway"
    id_field = "InternetGatewayId"
    describe_operation = "describe_internet_gateways"
    describe_parameter = "InternetGatewayIds"
    collection = "InternetGateways"
    resource_type = "internet-gateway"
    identity_fields = ("InternetGatewayId",)

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("Create an internet gateway as a standalone, detached resource.")
        response = self.client(session).create_internet_gateway(
            TagSpecifications=_tags(tags, self.resource_type, name),
        )
        gateway_id = response["InternetGateway"]["InternetGatewayId"]
        return CreatedResource(gateway_id, self._identity({
            "InternetGatewayId": gateway_id,
        }))

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_internet_gateway(InternetGatewayId=resource_id)

    def _safe_state(self, resource: dict) -> bool:
        return not resource.get("Attachments")


class NetworkAclHandler(EC2ResourceHandler):
    kind = "network-acl"
    id_field = "NetworkAclId"
    describe_operation = "describe_network_acls"
    describe_parameter = "NetworkAclIds"
    collection = "NetworkAcls"
    resource_type = "network-acl"
    identity_fields = ("NetworkAclId", "VpcId", "IsDefault")
    requires_vpc = True

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        vpc_id = _vpc_dependency(dependencies)
        response = self.client(session).create_network_acl(
            VpcId=vpc_id,
            TagSpecifications=_tags(tags, self.resource_type, name),
        )
        acl = response["NetworkAcl"]
        acl_id = acl["NetworkAclId"]
        return CreatedResource(acl_id, self._identity({
            "NetworkAclId": acl_id, "VpcId": vpc_id, "IsDefault": False,
        }))

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_network_acl(NetworkAclId=resource_id)

    def _safe_state(self, resource: dict) -> bool:
        return resource.get("IsDefault") is False and not resource.get("Associations")


class RouteTableHandler(EC2ResourceHandler):
    kind = "route-table"
    id_field = "RouteTableId"
    describe_operation = "describe_route_tables"
    describe_parameter = "RouteTableIds"
    collection = "RouteTables"
    resource_type = "route-table"
    identity_fields = ("RouteTableId", "VpcId")
    requires_vpc = True

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        vpc_id = _vpc_dependency(dependencies)
        response = self.client(session).create_route_table(
            VpcId=vpc_id,
            TagSpecifications=_tags(tags, self.resource_type, name),
        )
        route_table = response["RouteTable"]
        route_table_id = route_table["RouteTableId"]
        return CreatedResource(route_table_id, self._identity({
            "RouteTableId": route_table_id, "VpcId": vpc_id,
        }))

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_route_table(RouteTableId=resource_id)

    def _safe_state(self, resource: dict) -> bool:
        if resource.get("Associations"):
            return False
        routes = resource.get("Routes", [])
        return bool(routes) and all(
            route.get("GatewayId") == "local" and
            route.get("DestinationCidrBlock") is not None
            for route in routes
        )
