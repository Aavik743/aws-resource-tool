"""Mocked safety checks for explicitly selected public NAT networking."""

import json
import unittest
from unittest.mock import Mock

from aws_cli.handlers.public_network import PublicInternetGatewayHandler, PublicRouteTableHandler
from aws_cli.models import Dependency


class PublicNetworkTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        self.gateway = {"InternetGatewayId": "igw-01", "Attachments": []}
        self.table = {"RouteTableId": "rtb-01", "VpcId": "vpc-01", "Associations": [],
                      "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}]}
        self.client.create_internet_gateway.return_value = {"InternetGateway": self.gateway}
        self.client.create_route_table.return_value = {"RouteTable": self.table}
        self.client.describe_internet_gateways.return_value = {"InternetGateways": [self.gateway]}
        self.client.describe_route_tables.return_value = {"RouteTables": [self.table]}
        self.vpc = {"vpc": Dependency("vpc", "vpc-01")}
        self.dependencies = {
            **self.vpc, "subnet": Dependency("subnet", "subnet-01"),
            "gateway": Dependency("public-internet-gateway", "igw-01"),
        }

    def test_gateway_attachment_and_cleanup_only_target_the_recorded_vpc(self):
        handler = PublicInternetGatewayHandler()
        receipt = handler.create(self.session, "aws-resource-test", {}, self.vpc)
        states = []
        self.client.attach_internet_gateway.side_effect = lambda **kwargs: self.gateway.update(
            Attachments=[{"VpcId": "vpc-01", "State": "available"}]
        )
        handler.initialize_public(self.session, receipt.resource_id, receipt.identity, self.vpc,
                                  lambda *args: states.append(args))
        self.assertEqual(states, [("PUBLIC_ATTACH_PENDING",), ("PUBLIC_ATTACH_ACK",)])
        self.assertTrue(handler.matches_identity(self.session, receipt.resource_id, receipt.identity))
        self.gateway["Attachments"][0]["VpcId"] = "vpc-other"
        with self.assertRaisesRegex(ValueError, "changed"):
            handler.prepare_delete(self.session, receipt.resource_id, receipt.identity, lambda status: None)
        self.client.detach_internet_gateway.assert_not_called()
        self.gateway["Attachments"][0]["VpcId"] = "vpc-01"
        self.client.detach_internet_gateway.side_effect = lambda **kwargs: self.gateway.update(Attachments=[])
        states = []
        handler.prepare_delete(self.session, receipt.resource_id, receipt.identity, states.append)
        self.assertEqual(states, ["PUBLIC_DETACH_PENDING", "PUBLIC_DETACH_ACK"])
        self.client.delete_internet_gateway.assert_not_called()
        handler.delete_partial(self.session, receipt.resource_id, receipt.identity)
        self.client.delete_internet_gateway.assert_called_once_with(InternetGatewayId="igw-01")

    def test_route_association_receipt_is_checkpointed_before_verification(self):
        handler = PublicRouteTableHandler()
        receipt = handler.create(self.session, "aws-resource-test", {}, self.dependencies)
        states = []
        def route(**kwargs):
            self.table["Routes"].append({
                "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-01", "State": "active",
            })
            return {"Return": True}
        def associate(**kwargs):
            self.table["Associations"] = [{
                "SubnetId": "subnet-01", "RouteTableAssociationId": "rtbassoc-01",
                "AssociationState": {"State": "associated"}, "Main": False,
            }]
            return {"AssociationId": "rtbassoc-01"}
        self.client.create_route.side_effect = route
        self.client.associate_route_table.side_effect = associate
        identity = handler.initialize_public(self.session, receipt.resource_id, receipt.identity,
                                             self.dependencies, lambda *args: states.append(args))
        self.assertEqual([item[0] for item in states],
                         ["PUBLIC_ROUTE_PENDING", "PUBLIC_ROUTE_ACK",
                          "PUBLIC_ASSOC_PENDING", "PUBLIC_ASSOC_ACK"])
        self.assertEqual(json.loads(states[-1][1])["AssociationId"], "rtbassoc-01")
        self.assertTrue(handler.matches_identity(self.session, receipt.resource_id, identity))
        self.table["Associations"][0]["RouteTableAssociationId"] = "rtbassoc-other"
        with self.assertRaisesRegex(ValueError, "changed"):
            handler.prepare_delete(self.session, receipt.resource_id, identity, lambda status: None)
        self.client.disassociate_route_table.assert_not_called()
        self.table["Associations"][0]["RouteTableAssociationId"] = "rtbassoc-01"
        self.client.disassociate_route_table.side_effect = lambda **kwargs: self.table.update(Associations=[])
        states = []
        handler.prepare_delete(self.session, receipt.resource_id, identity, states.append)
        self.assertEqual(states, ["PUBLIC_DISASSOC_PENDING", "PUBLIC_DISASSOC_ACK"])
        self.client.delete_route_table.assert_not_called()
        handler.delete_partial(self.session, receipt.resource_id, identity, True, True)
        self.client.disassociate_route_table.assert_called_once_with(AssociationId="rtbassoc-01")
        self.client.delete_route_table.assert_called_once_with(RouteTableId="rtb-01")

    def test_unknown_association_response_remains_pending(self):
        handler = PublicRouteTableHandler()
        receipt = handler.create(self.session, "aws-resource-test", {}, self.dependencies)
        def route(**kwargs):
            self.table["Routes"].append({
                "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-01", "State": "active",
            })
            return {"Return": True}
        self.client.create_route.side_effect = route
        self.client.associate_route_table.return_value = {}
        states = []
        with self.assertRaisesRegex(ValueError, "returned no ID"):
            handler.initialize_public(self.session, receipt.resource_id, receipt.identity,
                                      self.dependencies, lambda *args: states.append(args))
        self.assertEqual(states[-1], ("PUBLIC_ASSOC_PENDING",))
        self.client.disassociate_route_table.assert_not_called()

    def test_cleanup_refuses_new_route_after_disassociation(self):
        handler = PublicRouteTableHandler()
        self.table["Routes"].append({
            "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-01", "State": "active",
        })
        self.table["Associations"] = [{
            "SubnetId": "subnet-01", "RouteTableAssociationId": "rtbassoc-01",
            "AssociationState": {"State": "associated"}, "Main": False,
        }]
        identity = json.dumps({"RouteTableId": "rtb-01", "VpcId": "vpc-01", "SubnetId": "subnet-01",
                               "GatewayId": "igw-01", "AssociationId": "rtbassoc-01"})
        def disassociate(**kwargs):
            self.table["Associations"] = []
            self.table["Routes"].append({"DestinationCidrBlock": "192.0.2.0/24", "GatewayId": "igw-other"})
        self.client.disassociate_route_table.side_effect = disassociate
        handler.prepare_delete(self.session, "rtb-01", identity, lambda status: None)
        with self.assertRaisesRegex(ValueError, "changed"):
            handler.delete_partial(self.session, "rtb-01", identity, True, True)
        self.client.delete_route_table.assert_not_called()

    def test_partial_cleanup_requires_route_acknowledgement(self):
        handler = PublicRouteTableHandler()
        receipt = handler.create(self.session, "aws-resource-test", {}, self.dependencies)
        self.table["Routes"].append({
            "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-01", "State": "active",
        })
        self.assertFalse(handler.matches_cleanup_identity(self.session, receipt.resource_id, receipt.identity))
        with self.assertRaisesRegex(ValueError, "changed"):
            handler.delete_partial(self.session, receipt.resource_id, receipt.identity)
        self.client.delete_route_table.assert_not_called()
        self.assertTrue(handler.matches_cleanup_identity(
            self.session, receipt.resource_id, receipt.identity, route_acknowledged=True
        ))


if __name__ == "__main__":
    unittest.main()
