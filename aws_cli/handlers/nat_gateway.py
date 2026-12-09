"""Explicit NAT gateway operations for a dedicated public network."""

import json
from datetime import datetime

from .vpc import EC2ResourceHandler, _tags
from ..models import CreatedResource, Dependency


class NatGatewayHandler(EC2ResourceHandler):
    kind = "nat-gateway"
    id_field = "NatGatewayId"
    describe_operation = "describe_nat_gateways"
    describe_parameter = "NatGatewayIds"
    collection = "NatGateways"
    resource_type = "natgateway"

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if sorted(kinds) != ["eip", "public-internet-gateway", "public-route-table", "subnet"]:
            raise ValueError("A NAT gateway requires a tracked EIP and dedicated public network.")

    def _public_network(self, session, dependencies: dict[str, Dependency]) -> tuple[str, str, str]:
        self.validate_plan_dependencies([item.kind for item in dependencies.values()])
        by_kind = {item.kind: item.resource_id for item in dependencies.values()}
        client = self.client(session)
        subnets = client.describe_subnets(SubnetIds=[by_kind["subnet"]]).get("Subnets", [])
        if len(subnets) != 1 or subnets[0].get("SubnetId") != by_kind["subnet"] or \
                subnets[0].get("State") != "available" or not subnets[0].get("VpcId"):
            raise ValueError("The tracked subnet is not available.")
        vpc_id = subnets[0]["VpcId"]
        addresses = client.describe_addresses(AllocationIds=[by_kind["eip"]]).get("Addresses", [])
        if len(addresses) != 1 or addresses[0].get("AllocationId") != by_kind["eip"] or \
                addresses[0].get("Domain") != "vpc" or any(addresses[0].get(key) for key in
                    ("AssociationId", "InstanceId", "NetworkInterfaceId", "PrivateIpAddress")):
            raise ValueError("The tracked EIP is absent or associated.")
        zone_name = subnets[0].get("AvailabilityZone")
        border_group = addresses[0].get("NetworkBorderGroup")
        if not zone_name or not border_group:
            raise ValueError("Subnet or EIP network-border-group evidence is missing.")
        zones = client.describe_availability_zones(ZoneNames=[zone_name]).get("AvailabilityZones", [])
        if len(zones) != 1 or zones[0].get("ZoneName") != zone_name or \
                zones[0].get("NetworkBorderGroup") != border_group:
            raise ValueError("The EIP and subnet network border groups do not match.")
        tables = client.describe_route_tables(
            RouteTableIds=[by_kind["public-route-table"]]
        ).get("RouteTables", [])
        if len(tables) != 1 or tables[0].get("RouteTableId") != by_kind["public-route-table"] or \
                tables[0].get("VpcId") != vpc_id:
            raise ValueError("The tracked route table is not in the subnet's VPC.")
        associations = tables[0].get("Associations", [])
        if not any(item.get("SubnetId") == by_kind["subnet"] and
                   item.get("AssociationState", {}).get("State") == "associated"
                   for item in associations):
            raise ValueError("The tracked subnet has no verified public route-table association.")
        routes = tables[0].get("Routes", [])
        if not any(route.get("DestinationCidrBlock") == "0.0.0.0/0" and
                   route.get("GatewayId") == by_kind["public-internet-gateway"] and
                   route.get("State") == "active" for route in routes):
            raise ValueError("The tracked subnet has no active route to the internet gateway.")
        gateways = client.describe_internet_gateways(
            InternetGatewayIds=[by_kind["public-internet-gateway"]]
        ).get("InternetGateways", [])
        if len(gateways) != 1 or gateways[0].get("InternetGatewayId") != by_kind["public-internet-gateway"] or \
                not any(item.get("VpcId") == vpc_id and item.get("State") == "available"
                        for item in gateways[0].get("Attachments", [])):
            raise ValueError("The tracked internet gateway is not attached to the subnet's VPC.")
        return by_kind["subnet"], by_kind["eip"], vpc_id

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        subnet_id, allocation_id, vpc_id = self._public_network(session, dependencies)
        response = self.client(session).create_nat_gateway(
            SubnetId=subnet_id, AllocationId=allocation_id, ConnectivityType="public",
            ClientToken=name, TagSpecifications=_tags(tags, self.resource_type, name),
        )
        gateway = response["NatGateway"]
        gateway_id = gateway["NatGatewayId"]
        created_at = gateway.get("CreateTime")
        addresses = gateway.get("NatGatewayAddresses", [])
        if not isinstance(created_at, datetime) or gateway.get("SubnetId") != subnet_id or \
                gateway.get("VpcId") != vpc_id or gateway.get("ConnectivityType") != "public" or \
                len(addresses) != 1 or addresses[0].get("AllocationId") != allocation_id:
            return CreatedResource(gateway_id, "")
        identity = {
            "NatGatewayId": gateway_id, "SubnetId": subnet_id, "VpcId": vpc_id,
            "ConnectivityType": "public", "AllocationId": allocation_id,
            "CreateTime": created_at.isoformat(),
        }
        return CreatedResource(gateway_id, json.dumps(identity, sort_keys=True, separators=(",", ":")))

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        if not self.matches_generation(session, resource_id, identity):
            return False
        expected = json.loads(identity)
        gateway = self._resource(session, resource_id)
        if gateway is None:
            return False
        addresses = gateway.get("NatGatewayAddresses", [])
        return (len(addresses) == 1 and addresses[0].get("AllocationId") == expected["AllocationId"]) or \
            (gateway.get("State") == "failed" and not addresses)

    def matches_generation(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        fields = ("NatGatewayId", "SubnetId", "VpcId", "AllocationId", "CreateTime")
        if not isinstance(expected, dict) or expected.get("NatGatewayId") != resource_id or \
                expected.get("ConnectivityType") != "public" or \
                any(not isinstance(expected.get(field), str) or not expected[field] for field in fields):
            return False
        gateway = self._resource(session, resource_id)
        if gateway is None:
            return False
        created_at = gateway.get("CreateTime")
        return isinstance(created_at, datetime) and created_at.isoformat() == expected.get("CreateTime") and \
            all(gateway.get(key) == expected.get(key)
                for key in ("NatGatewayId", "SubnetId", "VpcId", "ConnectivityType"))

    def state(self, session, resource_id: str) -> str:
        gateway = self._resource(session, resource_id)
        if gateway is None or gateway.get("State") not in ("pending", "available", "failed", "deleting", "deleted"):
            raise ValueError("The NAT gateway state is unverified.")
        return gateway["State"]

    def ready(self, session, resource_id: str) -> bool:
        gateway = self._resource(session, resource_id)
        if gateway is None:
            raise ValueError("The NAT gateway state is unverified.")
        state = gateway.get("State")
        if state == "available":
            return True
        if state == "pending":
            return False
        raise ValueError(f"NAT gateway is not available (state: {state}); investigate cleanup.")

    def delete(self, session, resource_id: str) -> None:
        response = self.client(session).delete_nat_gateway(NatGatewayId=resource_id)
        if response.get("NatGatewayId") != resource_id:
            raise ValueError("NAT gateway deletion acknowledgement did not match the tracked ID.")

    def exists(self, session, resource_id: str) -> bool:
        gateway = self._resource(session, resource_id)
        if gateway is None:
            raise ValueError("NAT gateway absence is not yet verified.")
        state = gateway.get("State")
        if state == "deleted":
            return False
        if state not in ("pending", "available", "failed", "deleting"):
            raise ValueError("NAT gateway state is unknown.")
        return True
