"""Explicit public-network operations for a dedicated NAT test."""

import json

from .vpc import InternetGatewayHandler, RouteTableHandler, _tags, _vpc_dependency
from ..models import CreatedResource, Dependency


class PublicInternetGatewayHandler(InternetGatewayHandler):
    kind = "public-internet-gateway"
    requires_vpc = True

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        vpc_id = _vpc_dependency(dependencies)
        gateway = self.client(session).create_internet_gateway(
            TagSpecifications=_tags(tags, "internet-gateway", name)
        )["InternetGateway"]
        gateway_id = gateway["InternetGatewayId"]
        return CreatedResource(gateway_id, json.dumps(
            {"InternetGatewayId": gateway_id, "VpcId": vpc_id}, sort_keys=True
        ))

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or expected.get("InternetGatewayId") != resource_id or \
                not expected.get("VpcId"):
            return False
        gateway = self._resource(session, resource_id)
        return gateway is not None and gateway.get("Attachments") == [
            {"VpcId": expected["VpcId"], "State": "available"}
        ]

    def matches_creation_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or expected.get("InternetGatewayId") != resource_id or \
                not expected.get("VpcId"):
            return False
        gateway = self._resource(session, resource_id)
        return gateway is not None and not gateway.get("Attachments")

    def initialize_public(self, session, resource_id: str, identity: str,
                          dependencies: dict[str, Dependency], checkpoint) -> str:
        expected = json.loads(identity)
        if not isinstance(expected, dict) or expected.get("InternetGatewayId") != resource_id or \
                expected.get("VpcId") != _vpc_dependency(dependencies):
            raise ValueError("Internet gateway dependency identity changed.")
        gateway = self._resource(session, resource_id)
        if gateway is None or gateway.get("Attachments"):
            raise ValueError("The new internet gateway is not detached.")
        checkpoint("PUBLIC_ATTACH_PENDING")
        self.client(session).attach_internet_gateway(
            InternetGatewayId=resource_id, VpcId=expected["VpcId"]
        )
        checkpoint("PUBLIC_ATTACH_ACK")
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Internet gateway attachment is not verified.")
        return identity

    def prepare_delete(self, session, resource_id: str, identity: str, checkpoint) -> None:
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Internet gateway attachment changed; refusing cleanup.")
        vpc_id = json.loads(identity)["VpcId"]
        checkpoint("PUBLIC_DETACH_PENDING")
        self.client(session).detach_internet_gateway(InternetGatewayId=resource_id, VpcId=vpc_id)
        checkpoint("PUBLIC_DETACH_ACK")

    def matches_cleanup_identity(self, session, resource_id: str, identity: str) -> bool:
        return self.matches_creation_identity(session, resource_id, identity)

    def delete_partial(self, session, resource_id: str, identity: str) -> None:
        if not self.matches_cleanup_identity(session, resource_id, identity):
            raise ValueError("Internet gateway is no longer detached; refusing cleanup.")
        self.client(session).delete_internet_gateway(InternetGatewayId=resource_id)


class PublicRouteTableHandler(RouteTableHandler):
    kind = "public-route-table"

    @staticmethod
    def _expected_routes(table: dict, gateway_id: str) -> bool:
        routes = table.get("Routes", [])
        public = [route for route in routes if route.get("DestinationCidrBlock") == "0.0.0.0/0"]
        return len(public) == 1 and public[0].get("GatewayId") == gateway_id and \
            public[0].get("State") == "active" and all(
                route is public[0] or route.get("GatewayId") == "local" for route in routes
            )

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if sorted(kinds) != ["public-internet-gateway", "subnet", "vpc"]:
            raise ValueError("A public route table needs a dedicated VPC, subnet and internet gateway.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        self.validate_plan_dependencies([item.kind for item in dependencies.values()])
        by_kind = {item.kind: item.resource_id for item in dependencies.values()}
        response = self.client(session).create_route_table(
            VpcId=by_kind["vpc"], TagSpecifications=_tags(tags, "route-table", name)
        )
        resource_id = response["RouteTable"]["RouteTableId"]
        return CreatedResource(resource_id, json.dumps({
            "RouteTableId": resource_id, "VpcId": by_kind["vpc"],
            "SubnetId": by_kind["subnet"], "GatewayId": by_kind["public-internet-gateway"],
        }, sort_keys=True))

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        fields = ("RouteTableId", "VpcId", "SubnetId", "GatewayId", "AssociationId")
        if not isinstance(expected, dict) or expected.get("RouteTableId") != resource_id or \
                any(not isinstance(expected.get(field), str) or not expected[field] for field in fields):
            return False
        table = self._resource(session, resource_id)
        if table is None or table.get("VpcId") != expected["VpcId"]:
            return False
        associations = table.get("Associations", [])
        if len(associations) != 1 or associations[0].get("Main") is not False or \
                associations[0].get("RouteTableAssociationId") != expected["AssociationId"] or \
                associations[0].get("SubnetId") != expected["SubnetId"] or \
                associations[0].get("AssociationState", {}).get("State") != "associated":
            return False
        return self._expected_routes(table, expected["GatewayId"])

    def matches_creation_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        fields = ("RouteTableId", "VpcId", "SubnetId", "GatewayId")
        if not isinstance(expected, dict) or expected.get("RouteTableId") != resource_id or \
                any(not isinstance(expected.get(field), str) or not expected[field] for field in fields):
            return False
        table = self._resource(session, resource_id)
        return table is not None and table.get("VpcId") == expected["VpcId"] and self._safe_state(table)

    def initialize_public(self, session, resource_id: str, identity: str,
                          dependencies: dict[str, Dependency], checkpoint) -> str:
        expected = json.loads(identity)
        self.validate_plan_dependencies([item.kind for item in dependencies.values()])
        by_kind = {item.kind: item.resource_id for item in dependencies.values()}
        if expected != {"RouteTableId": resource_id, "VpcId": by_kind["vpc"],
                        "SubnetId": by_kind["subnet"], "GatewayId": by_kind["public-internet-gateway"]}:
            raise ValueError("Public route table dependency identity changed.")
        table = self._resource(session, resource_id)
        if table is None or table.get("VpcId") != expected["VpcId"] or not self._safe_state(table):
            raise ValueError("The new route table is not unassociated and local-only.")
        checkpoint("PUBLIC_ROUTE_PENDING")
        response = self.client(session).create_route(
            RouteTableId=resource_id, DestinationCidrBlock="0.0.0.0/0",
            GatewayId=expected["GatewayId"]
        )
        if response.get("Return") is not True:
            raise ValueError("Public route creation was not acknowledged.")
        checkpoint("PUBLIC_ROUTE_ACK")
        table = self._resource(session, resource_id)
        if table is None or table.get("VpcId") != expected["VpcId"] or table.get("Associations") or \
                not self._expected_routes(table, expected["GatewayId"]):
            raise ValueError("Public route creation is not verified.")
        checkpoint("PUBLIC_ASSOC_PENDING")
        response = self.client(session).associate_route_table(
            RouteTableId=resource_id, SubnetId=expected["SubnetId"]
        )
        association_id = response.get("AssociationId")
        if not isinstance(association_id, str) or not association_id:
            raise ValueError("Public route association returned no ID.")
        expected["AssociationId"] = association_id
        identity = json.dumps(expected, sort_keys=True)
        checkpoint("PUBLIC_ASSOC_ACK", identity)
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Public route table association is not verified.")
        return identity

    def prepare_delete(self, session, resource_id: str, identity: str, checkpoint) -> None:
        if not self.matches_identity(session, resource_id, identity):
            raise ValueError("Public route table changed; refusing cleanup.")
        expected = json.loads(identity)
        checkpoint("PUBLIC_DISASSOC_PENDING")
        self.client(session).disassociate_route_table(AssociationId=expected["AssociationId"])
        checkpoint("PUBLIC_DISASSOC_ACK")

    def matches_cleanup_identity(self, session, resource_id: str, identity: str,
                                 route_acknowledged: bool = False,
                                 disassociation_acknowledged: bool = False) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        fields = ("RouteTableId", "VpcId", "SubnetId", "GatewayId")
        if not isinstance(expected, dict) or expected.get("RouteTableId") != resource_id or \
                any(not isinstance(expected.get(field), str) or not expected[field] for field in fields):
            return False
        association = expected.get("AssociationId")
        if disassociation_acknowledged:
            if not route_acknowledged or not isinstance(association, str) or not association:
                return False
        elif "AssociationId" in expected:
            return False
        table = self._resource(session, resource_id)
        return table is not None and table.get("VpcId") == expected["VpcId"] and \
            not table.get("Associations") and (
                self._expected_routes(table, expected["GatewayId"]) if route_acknowledged
                else self._safe_state(table)
            )

    def delete_partial(self, session, resource_id: str, identity: str,
                       route_acknowledged: bool = False,
                       disassociation_acknowledged: bool = False) -> None:
        if not self.matches_cleanup_identity(
                session, resource_id, identity, route_acknowledged, disassociation_acknowledged):
            raise ValueError("Public route table changed; refusing partial cleanup.")
        self.client(session).delete_route_table(RouteTableId=resource_id)
