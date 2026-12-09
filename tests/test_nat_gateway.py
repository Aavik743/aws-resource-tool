"""Offline tests for the NAT gateway handler."""

import unittest
from datetime import datetime, timezone
from unittest.mock import Mock, patch

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import Stubber

from aws_cli.handlers.nat_gateway import NatGatewayHandler
from aws_cli.models import Dependency


class NatGatewayTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        self.handler = NatGatewayHandler()
        self.dependencies = {
            "subnet": Dependency("subnet", "subnet-01"),
            "eip": Dependency("eip", "eipalloc-01"),
            "gateway": Dependency("public-internet-gateway", "igw-01"),
            "route": Dependency("public-route-table", "rtb-01"),
        }
        self.subnet = {"SubnetId": "subnet-01", "VpcId": "vpc-01", "State": "available",
                       "AvailabilityZone": "us-east-1a"}
        self.address = {"AllocationId": "eipalloc-01", "Domain": "vpc",
                        "NetworkBorderGroup": "us-east-1"}
        self.table = {
            "RouteTableId": "rtb-01", "VpcId": "vpc-01",
            "Associations": [{"SubnetId": "subnet-01", "AssociationState": {"State": "associated"}}],
            "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-01", "State": "active"}],
        }
        self.internet_gateway = {
            "InternetGatewayId": "igw-01",
            "Attachments": [{"VpcId": "vpc-01", "State": "available"}],
        }
        self.gateway = {
            "NatGatewayId": "nat-01", "SubnetId": "subnet-01", "VpcId": "vpc-01",
            "ConnectivityType": "public", "CreateTime": datetime(2026, 12, 8, tzinfo=timezone.utc),
            "NatGatewayAddresses": [{"AllocationId": "eipalloc-01"}], "State": "pending",
        }
        self.client.describe_subnets.return_value = {"Subnets": [self.subnet]}
        self.client.describe_addresses.return_value = {"Addresses": [self.address]}
        self.client.describe_availability_zones.return_value = {"AvailabilityZones": [{
            "ZoneName": "us-east-1a", "NetworkBorderGroup": "us-east-1",
        }]}
        self.client.describe_route_tables.return_value = {"RouteTables": [self.table]}
        self.client.describe_internet_gateways.return_value = {"InternetGateways": [self.internet_gateway]}
        self.client.create_nat_gateway.return_value = {"NatGateway": self.gateway}
        self.client.describe_nat_gateways.return_value = {"NatGateways": [self.gateway]}

    def create(self):
        return self.handler.create(self.session, "aws-resource-test", {"team": "omnitrix"}, self.dependencies)

    def test_creation_identity_readiness_tags_and_deletion_state(self):
        receipt = self.create()
        self.client.create_nat_gateway.assert_called_once_with(
            SubnetId="subnet-01", AllocationId="eipalloc-01", ConnectivityType="public",
            ClientToken="aws-resource-test", TagSpecifications=[{
                "ResourceType": "natgateway",
                "Tags": [{"Key": "Name", "Value": "aws-resource-test"},
                         {"Key": "team", "Value": "omnitrix"}],
            }],
        )
        self.assertTrue(self.handler.matches_identity(self.session, receipt.resource_id, receipt.identity))
        self.assertFalse(self.handler.ready(self.session, receipt.resource_id))
        self.gateway["State"] = "available"
        self.assertTrue(self.handler.ready(self.session, receipt.resource_id))
        self.handler.update_tags(self.session, receipt.resource_id, {"purpose": "test"})
        self.client.create_tags.assert_called_once_with(
            Resources=[receipt.resource_id], Tags=[{"Key": "purpose", "Value": "test"}]
        )
        self.gateway["Tags"] = [{"Key": "purpose", "Value": "test"}]
        self.assertEqual(self.handler.read_tags(self.session, receipt.resource_id), {"purpose": "test"})
        self.client.delete_nat_gateway.return_value = {"NatGatewayId": receipt.resource_id}
        self.handler.delete(self.session, receipt.resource_id)
        self.gateway["State"] = "deleting"
        self.assertTrue(self.handler.exists(self.session, receipt.resource_id))
        self.gateway["State"] = "deleted"
        self.assertFalse(self.handler.exists(self.session, receipt.resource_id))
        self.assertEqual(self.session.client.call_args.kwargs["config"].retries["total_max_attempts"], 1)

    def test_missing_dependencies_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "tracked EIP"):
            self.handler.create(self.session, "test", {}, {})
        self.client.create_nat_gateway.assert_not_called()

    def test_associated_eip_and_nonpublic_network_are_rejected(self):
        self.address["AssociationId"] = "eipassoc-other"
        with self.assertRaisesRegex(ValueError, "associated"):
            self.create()
        del self.address["AssociationId"]
        self.table["Routes"] = []
        with self.assertRaisesRegex(ValueError, "no active route"):
            self.create()
        self.client.create_nat_gateway.assert_not_called()

    def test_missing_association_or_gateway_is_rejected(self):
        self.table["Associations"] = []
        with self.assertRaisesRegex(ValueError, "no verified public route-table association"):
            self.create()
        self.table["Associations"] = [{"SubnetId": "subnet-01", "AssociationState": {"State": "associated"}}]
        self.internet_gateway["Attachments"] = [{"VpcId": "vpc-other", "State": "available"}]
        with self.assertRaisesRegex(ValueError, "not attached"):
            self.create()
        self.client.create_nat_gateway.assert_not_called()

    def test_network_border_group_mismatch_is_rejected(self):
        self.address["NetworkBorderGroup"] = "other"
        with self.assertRaisesRegex(ValueError, "border groups do not match"):
            self.create()
        self.client.create_nat_gateway.assert_not_called()

    def test_identity_change_and_untracked_secondary_address_fail(self):
        receipt = self.create()
        self.gateway["NatGatewayAddresses"].append({"AllocationId": "eipalloc-other"})
        self.assertFalse(self.handler.matches_identity(self.session, receipt.resource_id, receipt.identity))
        self.gateway["NatGatewayAddresses"].pop()
        self.gateway["VpcId"] = "vpc-other"
        self.assertFalse(self.handler.matches_identity(self.session, receipt.resource_id, receipt.identity))

    def test_missing_identity_evidence_preserves_the_returned_id(self):
        del self.gateway["CreateTime"]
        receipt = self.create()
        self.assertEqual(receipt.resource_id, "nat-01")
        self.assertEqual(receipt.identity, "")

    def test_create_request_conforms_to_ec2_service_model(self):
        client = boto3.Session(
            aws_access_key_id="test", aws_secret_access_key="test", region_name="us-east-1"
        ).client("ec2", config=Config(retries={"total_max_attempts": 1}))
        session = Mock()
        session.client.return_value = client
        with Stubber(client) as stub, patch.object(
                self.handler, "_public_network", return_value=("subnet-01", "eipalloc-01", "vpc-01")):
            stub.add_response("create_nat_gateway", {"NatGateway": self.gateway}, {
                "SubnetId": "subnet-01", "AllocationId": "eipalloc-01", "ConnectivityType": "public",
                "ClientToken": "aws-resource-test", "TagSpecifications": [{
                    "ResourceType": "natgateway",
                    "Tags": [{"Key": "Name", "Value": "aws-resource-test"}],
                }],
            })
            receipt = self.handler.create(session, "aws-resource-test", {}, self.dependencies)
            self.assertEqual(receipt.resource_id, "nat-01")
            stub.assert_no_pending_responses()

    def test_unknown_absence_and_denied_reads_are_not_deletion(self):
        self.client.describe_nat_gateways.return_value = {"NatGateways": []}
        with self.assertRaisesRegex(ValueError, "absence is not yet verified"):
            self.handler.exists(self.session, "nat-01")
        self.client.describe_nat_gateways.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}}, "DescribeNatGateways"
        )
        with self.assertRaises(ClientError):
            self.handler.exists(self.session, "nat-01")

    def test_failed_creation_and_mismatched_deletion_receipt_are_not_success(self):
        self.gateway["State"] = "failed"
        with self.assertRaisesRegex(ValueError, "investigate cleanup"):
            self.handler.ready(self.session, "nat-01")
        self.client.delete_nat_gateway.return_value = {"NatGatewayId": "nat-other"}
        with self.assertRaisesRegex(ValueError, "did not match"):
            self.handler.delete(self.session, "nat-01")

    def test_ambiguous_creation_is_not_retried(self):
        self.client.create_nat_gateway.side_effect = EndpointConnectionError(endpoint_url="https://ec2.test")
        with self.assertRaises(EndpointConnectionError):
            self.create()
        self.client.create_nat_gateway.assert_called_once()


if __name__ == "__main__":
    unittest.main()
