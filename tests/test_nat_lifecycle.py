"""Offline end-to-end tests for explicitly selected NAT networking."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import EndpointConnectionError

from aws_cli import manifests
from aws_cli.cli import main


class FakeEC2:
    def __init__(self):
        self.vpcs = {}
        self.subnets = {}
        self.gateways = {}
        self.tables = {}
        self.addresses = {}
        self.nats = {}
        self.events = []
        self.fail_association = False
        self.fail_route_verification = False
        self.fail_initial_table_verification = False
        self.fail_table_reads = False
        self.fail_gateway_reads = False
        self.disassociate_failure = None
        self.detach_failure = None
        self.disassociate_calls = 0
        self.detach_calls = 0
        self.route_delete_pending = False

    @staticmethod
    def tags(arguments):
        return arguments["TagSpecifications"][0]["Tags"]

    @staticmethod
    def describe(items, key, values):
        return {key: [items[item] for item in values if item in items]}

    def create_vpc(self, **args):
        item = {"VpcId": "vpc-01", "CidrBlock": args["CidrBlock"], "IsDefault": False,
                "State": "available", "Tags": self.tags(args)}
        self.vpcs[item["VpcId"]] = item
        return {"Vpc": item}

    def describe_vpcs(self, VpcIds):
        return self.describe(self.vpcs, "Vpcs", VpcIds)

    def delete_vpc(self, VpcId):
        self.events.append("vpc")
        del self.vpcs[VpcId]

    def create_subnet(self, **args):
        item = {"SubnetId": "subnet-01", "VpcId": args["VpcId"], "CidrBlock": args["CidrBlock"],
                "MapPublicIpOnLaunch": False, "State": "available", "AvailabilityZone": "us-east-1a",
                "Tags": self.tags(args)}
        self.subnets[item["SubnetId"]] = item
        return {"Subnet": item}

    def describe_subnets(self, SubnetIds):
        return self.describe(self.subnets, "Subnets", SubnetIds)

    def delete_subnet(self, SubnetId):
        self.events.append("subnet")
        del self.subnets[SubnetId]

    def create_internet_gateway(self, **args):
        item = {"InternetGatewayId": "igw-01", "Attachments": [], "Tags": self.tags(args)}
        self.gateways[item["InternetGatewayId"]] = item
        return {"InternetGateway": item}

    def describe_internet_gateways(self, InternetGatewayIds):
        if self.fail_gateway_reads:
            raise EndpointConnectionError(endpoint_url="https://ec2.test")
        return self.describe(self.gateways, "InternetGateways", InternetGatewayIds)

    def attach_internet_gateway(self, InternetGatewayId, VpcId):
        self.gateways[InternetGatewayId]["Attachments"] = [{"VpcId": VpcId, "State": "available"}]

    def detach_internet_gateway(self, InternetGatewayId, VpcId):
        self.detach_calls += 1
        self.gateways[InternetGatewayId]["Attachments"] = []
        if self.detach_failure == "lost-response":
            raise EndpointConnectionError(endpoint_url="https://ec2.test")
        if self.detach_failure == "read":
            self.fail_gateway_reads = True

    def delete_internet_gateway(self, InternetGatewayId):
        self.events.append("internet-gateway")
        del self.gateways[InternetGatewayId]

    def create_route_table(self, **args):
        item = {"RouteTableId": "rtb-01", "VpcId": args["VpcId"], "Tags": self.tags(args),
                "Associations": [], "Routes": [
                    {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}
                ]}
        self.tables[item["RouteTableId"]] = item
        if self.fail_initial_table_verification:
            self.fail_table_reads = True
        return {"RouteTable": item}

    def describe_route_tables(self, RouteTableIds):
        if self.fail_table_reads:
            raise EndpointConnectionError(endpoint_url="https://ec2.test")
        return self.describe(self.tables, "RouteTables", RouteTableIds)

    def create_route(self, RouteTableId, DestinationCidrBlock, GatewayId):
        self.tables[RouteTableId]["Routes"].append({
            "DestinationCidrBlock": DestinationCidrBlock, "GatewayId": GatewayId, "State": "active",
        })
        if self.fail_route_verification:
            self.fail_table_reads = True
        return {"Return": True}

    def associate_route_table(self, RouteTableId, SubnetId):
        if self.fail_association:
            raise EndpointConnectionError(endpoint_url="https://ec2.test")
        self.tables[RouteTableId]["Associations"] = [{
            "RouteTableAssociationId": "rtbassoc-01", "SubnetId": SubnetId, "Main": False,
            "AssociationState": {"State": "associated"},
        }]
        return {"AssociationId": "rtbassoc-01"}

    def disassociate_route_table(self, AssociationId):
        self.disassociate_calls += 1
        self.tables["rtb-01"]["Associations"] = []
        if self.disassociate_failure == "lost-response":
            raise EndpointConnectionError(endpoint_url="https://ec2.test")
        if self.disassociate_failure == "read":
            self.fail_table_reads = True

    def delete_route_table(self, RouteTableId):
        self.events.append("route-table")
        if not self.route_delete_pending:
            del self.tables[RouteTableId]

    def allocate_address(self, **args):
        item = {"AllocationId": "eipalloc-01", "PublicIp": "192.0.2.1",
                "Domain": "vpc", "NetworkBorderGroup": "us-east-1", "Tags": self.tags(args)}
        self.addresses[item["AllocationId"]] = item
        return dict(item)

    def describe_addresses(self, AllocationIds):
        return self.describe(self.addresses, "Addresses", AllocationIds)

    def describe_availability_zones(self, ZoneNames):
        return {"AvailabilityZones": [{"ZoneName": ZoneNames[0], "NetworkBorderGroup": "us-east-1"}]}

    def release_address(self, AllocationId):
        self.events.append("eip")
        del self.addresses[AllocationId]

    def create_nat_gateway(self, **args):
        item = {"NatGatewayId": "nat-01", "SubnetId": args["SubnetId"], "VpcId": "vpc-01",
                "ConnectivityType": "public", "CreateTime": datetime(2026, 12, 8, tzinfo=timezone.utc),
                "NatGatewayAddresses": [{"AllocationId": args["AllocationId"]}],
                "State": "pending", "Tags": self.tags(args)}
        self.nats[item["NatGatewayId"]] = item
        self.addresses[args["AllocationId"]]["AssociationId"] = "eipassoc-01"
        return {"NatGateway": dict(item)}

    def describe_nat_gateways(self, NatGatewayIds):
        return self.describe(self.nats, "NatGateways", NatGatewayIds)

    def delete_nat_gateway(self, NatGatewayId):
        self.events.append("nat-gateway")
        self.nats[NatGatewayId]["State"] = "deleting"
        return {"NatGatewayId": NatGatewayId}

    def create_tags(self, Resources, Tags):
        for resource_id in Resources:
            for collection in (self.vpcs, self.subnets, self.gateways, self.tables, self.addresses, self.nats):
                if resource_id in collection:
                    old = {item["Key"]: item["Value"] for item in collection[resource_id]["Tags"]}
                    old.update({item["Key"]: item["Value"] for item in Tags})
                    collection[resource_id]["Tags"] = [{"Key": key, "Value": value} for key, value in old.items()]


class NatLifecycleTests(unittest.TestCase):
    kinds = "vpc,subnet,internet-gateway,route-table,eip,nat-gateway"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.client = FakeEC2()
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        for target, value in (
            ("aws_cli.cli.Path", self.root),
            ("aws_cli.cli.create_session", self.session),
            ("aws_cli.executor.guard", {"Account": "325880643273", "Arn": "test"}),
        ):
            change = patch(target, return_value=value)
            change.start()
            self.addCleanup(change.stop)

    def call(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def create(self):
        return self.call(["create", "--types", self.kinds, "--nat-public-network",
                          "--confirm-nat-cost", "--yes"])

    def test_create_tag_and_reverse_order_async_deletion(self):
        code, output, error = self.create()
        self.assertEqual(code, 1, error)
        self.assertIn("provisioning is pending", error)
        self.assertIn("public-route-table", output)
        run = manifests.inventory(self.root)[0]
        self.assertEqual(run["resources"][-1]["status"], "UNVERIFIED")
        self.client.nats["nat-01"]["State"] = "available"
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 0)
        self.assertEqual(self.call(["tag", "--run", run["run_id"], "--set", "purpose=test", "--yes"])[0], 0)
        code, _, error = self.call(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 1, error)
        self.assertIn("Deletion is pending", error)
        self.assertEqual(self.client.events, ["nat-gateway"])
        self.client.nats["nat-01"]["State"] = "deleted"
        self.client.addresses["eipalloc-01"].pop("AssociationId")
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 0)
        code, _, error = self.call(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 0, error)
        saved = manifests.load(self.root, run["run_id"])
        self.assertTrue(all(item["status"] == "DELETED" for item in saved["resources"]))
        self.assertLess(self.client.events.index("nat-gateway"), self.client.events.index("eip"))
        self.assertLess(self.client.events.index("route-table"), self.client.events.index("subnet"))
        self.assertLess(self.client.events.index("route-table"), self.client.events.index("internet-gateway"))
        self.assertEqual(self.client.events[-1], "vpc")

    def test_ambiguous_route_association_is_not_retried(self):
        self.client.fail_association = True
        code, _, _ = self.create()
        self.assertEqual(code, 1)
        run = manifests.inventory(self.root)[0]
        route = next(item for item in run["resources"] if item["type"] == "public-route-table")
        self.assertEqual(route["status"], "PUBLIC_ASSOC_PENDING")
        self.client.fail_association = False
        code, output, _ = self.call(["status", "--run", run["run_id"], "--recover"])
        self.assertEqual(code, 1)
        self.assertIn("manual investigation", output)
        self.assertEqual(self.client.tables["rtb-01"]["Associations"], [])
        self.assertEqual(self.client.events, [])

    def test_pending_and_failed_nat_never_become_active(self):
        code, _, _ = self.create()
        self.assertEqual(code, 1)
        run = manifests.inventory(self.root)[0]
        code, output, _ = self.call(["status", "--run", run["run_id"], "--recover"])
        self.assertEqual(code, 1)
        self.assertIn("provisioning still pending", output)
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][-1]["status"], "UNVERIFIED")
        self.client.nats["nat-01"]["State"] = "failed"
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 0)
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][-1]["status"], "FAILED")
        code, _, error = self.call(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 1, error)
        self.assertEqual(self.client.events, ["nat-gateway"])

    def test_untracked_nat_address_blocks_deletion(self):
        self.assertEqual(self.create()[0], 1)
        run = manifests.inventory(self.root)[0]
        self.client.nats["nat-01"]["State"] = "available"
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 0)
        self.client.nats["nat-01"]["NatGatewayAddresses"].append({"AllocationId": "eipalloc-other"})
        code, _, error = self.call(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("identity has changed", error)
        self.assertEqual(self.client.events, [])

    def test_acknowledged_unassociated_route_can_be_cleaned_up(self):
        self.client.fail_route_verification = True
        code, _, _ = self.create()
        self.assertEqual(code, 1)
        run = manifests.inventory(self.root)[0]
        route = next(item for item in run["resources"] if item["type"] == "public-route-table")
        self.assertEqual(route["status"], "PUBLIC_ROUTE_ACK")
        self.client.fail_table_reads = False
        code, output, error = self.call(["status", "--run", run["run_id"], "--recover"])
        self.assertEqual(code, 0, error)
        self.assertIn("verified for cleanup", output)
        saved = manifests.load(self.root, run["run_id"])
        route = next(item for item in saved["resources"] if item["type"] == "public-route-table")
        self.assertEqual(route["status"], "CLEANUP_READY")
        code, _, error = self.call(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 0, error)
        self.assertIn("route-table", self.client.events)
        self.assertEqual(self.client.events[-1], "vpc")
        self.assertNotIn("nat-gateway", self.client.events)

    def test_uninitialized_route_can_be_cleaned_up(self):
        self.client.fail_initial_table_verification = True
        code, _, _ = self.create()
        self.assertEqual(code, 1)
        run = manifests.inventory(self.root)[0]
        route = next(item for item in run["resources"] if item["type"] == "public-route-table")
        self.assertEqual(route["status"], "UNVERIFIED")
        self.client.fail_table_reads = False
        code, _, error = self.call(["status", "--run", run["run_id"], "--recover"])
        self.assertEqual(code, 0, error)
        route = next(item for item in manifests.load(self.root, run["run_id"])["resources"]
                     if item["type"] == "public-route-table")
        self.assertEqual(route["status"], "CLEANUP_READY")
        code, _, error = self.call(["delete", "--run", run["run_id"], "--yes"])
        self.assertEqual(code, 0, error)
        self.assertIn("route-table", self.client.events)

    def prepare_deleted_nat(self):
        self.assertEqual(self.create()[0], 1)
        run = manifests.inventory(self.root)[0]
        self.client.nats["nat-01"]["State"] = "available"
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 0)
        self.assertEqual(self.call(["delete", "--run", run["run_id"], "--yes"])[0], 1)
        self.client.nats["nat-01"]["State"] = "deleted"
        self.client.addresses["eipalloc-01"].pop("AssociationId")
        self.assertEqual(self.call(["status", "--run", run["run_id"], "--recover"])[0], 0)
        return run["run_id"]

    def test_acknowledged_disassociation_recovers_without_repeating_it(self):
        run_id = self.prepare_deleted_nat()
        self.client.disassociate_failure = "read"
        self.assertEqual(self.call(["delete", "--run", run_id, "--yes"])[0], 1)
        route = next(item for item in manifests.load(self.root, run_id)["resources"]
                     if item["type"] == "public-route-table")
        self.assertEqual(route["status"], "PUBLIC_DISASSOC_ACK")
        self.assertNotIn("route-table", self.client.events)
        self.client.fail_table_reads = False
        self.assertEqual(self.call(["status", "--run", run_id, "--recover"])[0], 0)
        route = next(item for item in manifests.load(self.root, run_id)["resources"]
                     if item["type"] == "public-route-table")
        self.assertEqual(route["status"], "CLEANUP_READY")
        self.assertEqual(self.call(["delete", "--run", run_id, "--yes"])[0], 0)
        self.assertEqual(self.client.disassociate_calls, 1)
        self.assertEqual(self.client.events[-1], "vpc")

    def test_acknowledged_detachment_recovers_without_repeating_it(self):
        run_id = self.prepare_deleted_nat()
        self.client.detach_failure = "read"
        self.assertEqual(self.call(["delete", "--run", run_id, "--yes"])[0], 1)
        gateway = next(item for item in manifests.load(self.root, run_id)["resources"]
                       if item["type"] == "public-internet-gateway")
        self.assertEqual(gateway["status"], "PUBLIC_DETACH_ACK")
        self.assertNotIn("internet-gateway", self.client.events)
        self.client.fail_gateway_reads = False
        self.assertEqual(self.call(["status", "--run", run_id, "--recover"])[0], 0)
        self.assertEqual(self.call(["delete", "--run", run_id, "--yes"])[0], 0)
        self.assertEqual(self.client.detach_calls, 1)

    def test_acknowledged_disassociation_requires_unchanged_ownership(self):
        run_id = self.prepare_deleted_nat()
        self.client.disassociate_failure = "read"
        self.assertEqual(self.call(["delete", "--run", run_id, "--yes"])[0], 1)
        self.client.fail_table_reads = False
        self.client.tables["rtb-01"]["Tags"] = [
            item for item in self.client.tables["rtb-01"]["Tags"] if item["Key"] != "run-id"
        ]
        code, output, _ = self.call(["status", "--run", run_id, "--recover"])
        self.assertEqual(code, 1)
        self.assertIn("cleanup state unverified", output)
        route = next(item for item in manifests.load(self.root, run_id)["resources"]
                     if item["type"] == "public-route-table")
        self.assertEqual(route["status"], "PUBLIC_DISASSOC_ACK")
        self.assertNotIn("route-table", self.client.events)

    def assert_lost_cleanup_response_is_not_retried(self, step, kind, status):
        run_id = self.prepare_deleted_nat()
        setattr(self.client, f"{step}_failure", "lost-response")
        self.assertEqual(self.call(["delete", "--run", run_id, "--yes"])[0], 1)
        item = next(item for item in manifests.load(self.root, run_id)["resources"] if item["type"] == kind)
        self.assertEqual(item["status"], status)
        code, output, _ = self.call(["status", "--run", run_id, "--recover"])
        self.assertEqual(code, 1)
        self.assertIn("manual investigation", output)
        self.assertEqual(getattr(self.client, f"{step}_calls"), 1)

    def test_lost_disassociation_response_is_not_retried(self):
        self.assert_lost_cleanup_response_is_not_retried(
            "disassociate", "public-route-table", "PUBLIC_DISASSOC_PENDING"
        )

    def test_lost_detachment_response_is_not_retried(self):
        self.assert_lost_cleanup_response_is_not_retried(
            "detach", "public-internet-gateway", "PUBLIC_DETACH_PENDING"
        )

    def test_acknowledged_route_deletion_can_remain_pending(self):
        run_id = self.prepare_deleted_nat()
        self.client.route_delete_pending = True
        self.assertEqual(self.call(["delete", "--run", run_id, "--yes"])[0], 1)
        code, output, error = self.call(["status", "--run", run_id, "--recover"])
        self.assertEqual(code, 1, error)
        self.assertIn("deletion still pending", output)
        del self.client.tables["rtb-01"]
        self.assertEqual(self.call(["status", "--run", run_id, "--recover"])[0], 0)
        self.assertEqual(self.call(["delete", "--run", run_id, "--yes"])[0], 0)
        self.assertEqual(self.client.disassociate_calls, 1)

    def test_yes_does_not_skip_separate_nat_cost_confirmation(self):
        with patch("builtins.input", return_value="n"), patch("aws_cli.cli.create_session") as session:
            code, output, _ = self.call(["create", "--types", self.kinds, "--nat-public-network", "--yes"])
        self.assertEqual(code, 0)
        self.assertIn("Cancelled", output)
        self.assertIn("concurrently attached EIP", output)
        self.assertIn("manual investigation and cleanup", output)
        session.assert_not_called()
        self.assertEqual(manifests.inventory(self.root), [])


if __name__ == "__main__":
    unittest.main()
