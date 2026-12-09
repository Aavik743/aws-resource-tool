"""Mocked lifecycle and safety tests for the VPC resource handlers."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError
from botocore.exceptions import EndpointConnectionError

from aws_cli import executor, manifests, registry
from aws_cli.handlers.vpc import (
    DhcpOptionsHandler,
    InternetGatewayHandler,
    NetworkAclHandler,
    RouteTableHandler,
    SecurityGroupHandler,
    SubnetHandler,
    VPCHandler,
)
from aws_cli.models import CreateSpec, CreatedResource, Dependency


TAGS = {
    "team": "omnitrix",
    "managed-by": "aws-resource-tool",
    "created-by": "tester",
    "run-id": "test-run",
}
VPC = "vpc-0123456789abcdef0"


class VPCLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        self.dependency = {"vpc-key": Dependency("vpc", VPC)}

    def resource_case(self, handler, response, resource, resource_id):
        self.client.reset_mock()
        self.client.create_tags.return_value = {}
        self.client.delete_tags.return_value = {}
        operation = getattr(self.client, handler.describe_operation)
        operation.return_value = {handler.collection: [resource]}
        return handler, response, resource, resource_id

    def test_registered_resource_lifecycles_and_identity(self):
        cases = [
            self.resource_case(VPCHandler(),
                {"Vpc": {"VpcId": VPC}},
                {"VpcId": VPC, "CidrBlock": "10.0.0.0/16", "IsDefault": False,
                 "State": "available",
                 "Tags": [{"Key": "Name", "Value": "aws-resource-test"},
                          {"Key": "team", "Value": "omnitrix"}]}, VPC),
            self.resource_case(SubnetHandler(),
                {"Subnet": {"SubnetId": "subnet-01"}},
                {"SubnetId": "subnet-01", "VpcId": VPC, "CidrBlock": "10.0.1.0/24",
                 "MapPublicIpOnLaunch": False, "State": "available",
                 "Tags": [{"Key": "Name", "Value": "aws-resource-test"},
                          {"Key": "team", "Value": "omnitrix"}]}, "subnet-01"),
            self.resource_case(SecurityGroupHandler(),
                {"GroupId": "sg-01"},
                {"GroupId": "sg-01", "VpcId": VPC, "GroupName": "aws-resource-test",
                 "IpPermissions": [], "IpPermissionsEgress": [],
                 "Tags": [{"Key": "Name", "Value": "aws-resource-test"},
                          {"Key": "team", "Value": "omnitrix"}]}, "sg-01"),
            self.resource_case(InternetGatewayHandler(),
                {"InternetGateway": {"InternetGatewayId": "igw-01"}},
                {"InternetGatewayId": "igw-01", "Attachments": [],
                 "Tags": [{"Key": "Name", "Value": "aws-resource-test"},
                          {"Key": "team", "Value": "omnitrix"}]}, "igw-01"),
            self.resource_case(NetworkAclHandler(),
                {"NetworkAcl": {"NetworkAclId": "acl-01"}},
                {"NetworkAclId": "acl-01", "VpcId": VPC, "IsDefault": False,
                 "Associations": [],
                 "Tags": [{"Key": "Name", "Value": "aws-resource-test"},
                          {"Key": "team", "Value": "omnitrix"}]}, "acl-01"),
            self.resource_case(RouteTableHandler(),
                {"RouteTable": {"RouteTableId": "rtb-01"}},
                {"RouteTableId": "rtb-01", "VpcId": VPC, "Associations": [],
                 "Routes": [{"GatewayId": "local", "DestinationCidrBlock": "10.0.0.0/16"}],
                 "Tags": [{"Key": "Name", "Value": "aws-resource-test"},
                          {"Key": "team", "Value": "omnitrix"}]}, "rtb-01"),
        ]
        for handler, response, resource, resource_id in cases:
            with self.subTest(kind=handler.kind):
                if handler.kind == "subnet":
                    self.client.create_subnet.return_value = response
                elif handler.kind == "security-group":
                    self.client.create_security_group.return_value = response
                elif handler.kind == "internet-gateway":
                    self.client.create_internet_gateway.return_value = response
                elif handler.kind == "network-acl":
                    self.client.create_network_acl.return_value = response
                elif handler.kind == "route-table":
                    self.client.create_route_table.return_value = response
                elif handler.kind == "vpc":
                    self.client.create_vpc.return_value = response
                operation = getattr(self.client, handler.describe_operation)
                operation.return_value = {handler.collection: [resource]}
                dependencies = {} if handler.kind in ("vpc", "internet-gateway") else self.dependency

                receipt = handler.create(self.session, "aws-resource-test", TAGS, dependencies)
                self.assertEqual(receipt.resource_id, resource_id)
                create_operation = getattr(
                    self.client, f"create_{handler.kind.replace('-', '_')}"
                )
                create_operation.assert_called_once()
                self.assertEqual(create_operation.call_args.kwargs["TagSpecifications"], [{
                    "ResourceType": handler.resource_type,
                    "Tags": [{"Key": key, "Value": value}
                             for key, value in sorted({**TAGS, "Name": "aws-resource-test"}.items())],
                }])
                self.assertTrue(handler.matches_identity(self.session, resource_id, receipt.identity))
                self.assertEqual(handler.read_tags(self.session, resource_id), {
                    "Name": "aws-resource-test", "team": "omnitrix",
                })
                self.client.reset_mock()
                handler.update_tags(self.session, resource_id, {"purpose": "test", "remove": None})
                self.client.create_tags.assert_called_once_with(
                    Resources=[resource_id], Tags=[{"Key": "purpose", "Value": "test"}]
                )
                self.client.delete_tags.assert_called_once_with(
                    Resources=[resource_id], Tags=[{"Key": "remove"}]
                )
                resource["Tags"] = [
                    {"Key": "Name", "Value": "aws-resource-test"},
                    {"Key": "team", "Value": "omnitrix"},
                    {"Key": "purpose", "Value": "test"},
                ]
                self.assertEqual(
                    handler.read_tags(self.session, resource_id),
                    {"Name": "aws-resource-test", "team": "omnitrix", "purpose": "test"},
                )
                handler.delete(self.session, resource_id)
                self.assertTrue(handler.exists(self.session, resource_id))
                operation.return_value = {handler.collection: []}
                self.assertFalse(handler.exists(self.session, resource_id))

                changed = dict(resource)
                changed[handler.identity_fields[-1]] = "changed"
                operation.return_value = {handler.collection: [changed]}
                if handler.identity_fields[-1] == handler.id_field:
                    with self.assertRaisesRegex(ValueError, "exact tracked EC2 resource"):
                        handler.matches_identity(self.session, resource_id, receipt.identity)
                else:
                    self.assertFalse(handler.matches_identity(self.session, resource_id, receipt.identity))

    def test_create_requires_owned_vpc_and_never_targets_default_resources(self):
        for handler in (SubnetHandler(), SecurityGroupHandler(),
                        NetworkAclHandler(), RouteTableHandler()):
            with self.subTest(kind=handler.kind):
                with self.assertRaisesRegex(ValueError, "tracked, tool-created VPC"):
                    handler.create(self.session, "test", TAGS, {})
        self.client.create_vpc.assert_not_called()
        self.client.describe_security_groups.assert_not_called()
        self.client.describe_network_acls.assert_not_called()

    def test_instance_subnet_uses_and_verifies_selected_zone(self):
        handler = SubnetHandler()
        self.client.create_subnet.return_value = {"Subnet": {"SubnetId": "subnet-01"}}
        receipt = handler.create_in_zone(self.session, "aws-resource-test", TAGS, self.dependency, "us-east-1a")
        self.assertEqual(self.client.create_subnet.call_args.kwargs["AvailabilityZone"], "us-east-1a")
        self.client.describe_subnets.return_value = {"Subnets": [{
            "SubnetId": receipt.resource_id, "AvailabilityZone": "us-east-1a",
        }]}
        handler.verify_zone(self.session, receipt.resource_id, "us-east-1a")
        with self.assertRaisesRegex(ValueError, "Availability Zone"):
            handler.verify_zone(self.session, receipt.resource_id, "us-east-1e")

    def test_only_confirmed_not_found_means_absent(self):
        handler = VPCHandler()
        self.client.describe_vpcs.side_effect = ClientError(
            {"Error": {"Code": "InvalidVpcID.NotFound", "Message": "missing"}},
            "DescribeVpcs",
        )
        self.assertFalse(handler.exists(self.session, VPC))
        self.client.describe_vpcs.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}},
            "DescribeVpcs",
        )
        with self.assertRaises(ClientError):
            handler.exists(self.session, VPC)

    def test_security_group_removes_only_the_new_groups_default_egress(self):
        handler = SecurityGroupHandler()
        default = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        group = {"GroupId": "sg-01", "VpcId": VPC, "GroupName": "test",
                 "IpPermissions": [], "IpPermissionsEgress": default}
        clean_group = {**group, "IpPermissionsEgress": []}
        self.client.describe_security_groups.side_effect = [
            {"SecurityGroups": [group]}, {"SecurityGroups": [clean_group]},
        ]
        identity = json.dumps(
            {"GroupId": "sg-01", "GroupName": "test", "VpcId": VPC},
            sort_keys=True, separators=(",", ":"),
        )
        handler.initialize(self.session, "sg-01", identity, self.dependency)
        self.client.revoke_security_group_egress.assert_called_once_with(
            GroupId="sg-01", IpPermissions=default
        )
        self.client.describe_security_groups.side_effect = None
        self.client.describe_security_groups.return_value = {"SecurityGroups": [clean_group]}
        self.assertTrue(handler.matches_identity(self.session, "sg-01", identity))

    def test_security_group_refuses_unexpected_rules_or_identity(self):
        handler = SecurityGroupHandler()
        group = {"GroupId": "sg-01", "VpcId": VPC, "GroupName": "test",
                 "IpPermissions": [], "IpPermissionsEgress": [
                     {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                      "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                 ]}
        self.client.describe_security_groups.return_value = {"SecurityGroups": [group]}
        identity = json.dumps(
            {"GroupId": "sg-01", "GroupName": "test", "VpcId": VPC},
            sort_keys=True, separators=(",", ":"),
        )
        with self.assertRaisesRegex(ValueError, "Unexpected egress"):
            handler.initialize(self.session, "sg-01", identity, self.dependency)
        self.assertFalse(self.client.revoke_security_group_egress.called)
        with self.assertRaisesRegex(ValueError, "identity changed"):
            handler.initialize(self.session, "sg-01", "{}", self.dependency)

    def test_default_security_group_is_never_mutated(self):
        handler = SecurityGroupHandler()
        group = {"GroupId": "sg-default", "VpcId": VPC, "GroupName": "default",
                 "IpPermissions": [], "IpPermissionsEgress": []}
        self.client.describe_security_groups.return_value = {"SecurityGroups": [group]}
        identity = json.dumps({
            "GroupId": "sg-default", "GroupName": "default", "VpcId": VPC,
        }, sort_keys=True, separators=(",", ":"))
        with self.assertRaisesRegex(ValueError, "default security group"):
            handler.initialize(self.session, "sg-default", identity, self.dependency)
        self.assertFalse(handler.matches_identity(self.session, "sg-default", identity))
        self.client.revoke_security_group_egress.assert_not_called()
        self.client.delete_security_group.assert_not_called()

    def test_default_vpc_acl_and_main_route_table_do_not_match_owned_identity(self):
        vpc_handler = VPCHandler()
        self.client.describe_vpcs.return_value = {"Vpcs": [{
            "VpcId": VPC, "CidrBlock": "10.0.0.0/16", "IsDefault": True,
            "State": "available",
        }]}
        vpc_identity = json.dumps({
            "VpcId": VPC, "CidrBlock": "10.0.0.0/16", "IsDefault": False,
        }, sort_keys=True, separators=(",", ":"))
        self.assertFalse(vpc_handler.matches_identity(self.session, VPC, vpc_identity))

        acl_handler = NetworkAclHandler()
        self.client.describe_network_acls.return_value = {"NetworkAcls": [{
            "NetworkAclId": "acl-default", "VpcId": VPC, "IsDefault": True,
            "Associations": [],
        }]}
        acl_identity = json.dumps({
            "NetworkAclId": "acl-default", "VpcId": VPC, "IsDefault": False,
        }, sort_keys=True, separators=(",", ":"))
        self.assertFalse(acl_handler.matches_identity(self.session, "acl-default", acl_identity))

        route_handler = RouteTableHandler()
        self.client.describe_route_tables.return_value = {"RouteTables": [{
            "RouteTableId": "rtb-main", "VpcId": VPC,
            "Associations": [{"Main": True}],
            "Routes": [{"GatewayId": "local", "DestinationCidrBlock": "10.0.0.0/16"}],
        }]}
        route_identity = json.dumps({
            "RouteTableId": "rtb-main", "VpcId": VPC,
        }, sort_keys=True, separators=(",", ":"))
        self.assertFalse(route_handler.matches_identity(self.session, "rtb-main", route_identity))
        self.client.delete_vpc.assert_not_called()
        self.client.delete_network_acl.assert_not_called()
        self.client.delete_route_table.assert_not_called()

    def test_subnet_disables_public_ip_assignment_and_verifies_it(self):
        handler = SubnetHandler()
        subnet = {"SubnetId": "subnet-01", "VpcId": VPC, "CidrBlock": "10.0.1.0/24",
                  "MapPublicIpOnLaunch": True, "State": "available"}
        private_subnet = {**subnet, "MapPublicIpOnLaunch": False}
        self.client.describe_subnets.side_effect = [
            {"Subnets": [subnet]}, {"Subnets": [private_subnet]},
        ]
        identity = json.dumps({
            "SubnetId": "subnet-01", "VpcId": VPC, "CidrBlock": "10.0.1.0/24",
            "MapPublicIpOnLaunch": False,
        }, sort_keys=True, separators=(",", ":"))
        handler.initialize(self.session, "subnet-01", identity, self.dependency)
        self.client.modify_subnet_attribute.assert_called_once_with(
            SubnetId="subnet-01", MapPublicIpOnLaunch={"Value": False}
        )

class DependencyExecutionTests(unittest.TestCase):
    class TrackedHandler:
        def __init__(self, kind, events, resources):
            self.kind = kind
            self.events = events
            self.resources = resources

        def create(self, session, name, tags, dependencies):
            self.events.append(("create", self.kind))
            if self.kind != "vpc":
                if len(dependencies) != 1 or next(iter(dependencies.values())).kind != "vpc":
                    raise ValueError("Missing VPC")
            resource_id = f"{self.kind}-id"
            self.resources[resource_id] = dict(tags)
            return CreatedResource(resource_id, f"identity:{resource_id}")

        def matches_identity(self, session, resource_id, identity):
            return identity == f"identity:{resource_id}"

        def read_tags(self, session, resource_id):
            return dict(self.resources[resource_id])

        def update_tags(self, session, resource_id, changes):
            for key, value in changes.items():
                if value is None:
                    self.resources[resource_id].pop(key, None)
                else:
                    self.resources[resource_id][key] = value

        def delete(self, session, resource_id):
            self.events.append(("delete", self.kind))
            del self.resources[resource_id]

        def exists(self, session, resource_id):
            return resource_id in self.resources

    def test_created_dependencies_are_checkpointed_and_deleted_in_reverse_order(self):
        events = []
        resources = {}
        handlers = {
            kind: self.TrackedHandler(kind, events, resources)
            for kind in ("vpc", "subnet", "security-group")
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.dict(registry.HANDLERS, handlers, clear=True), \
                    patch("aws_cli.executor.guard", return_value={
                        "Account": "325880643273", "Arn": "test-arn"
                    }):
                run_id = executor.create(
                    Mock(region_name="us-east-1"), root,
                    ["vpc", "subnet", "security-group"], {},
                    plan=[
                        CreateSpec("vpc-key", "vpc"),
                        CreateSpec("subnet-key", "subnet", ("vpc-key",)),
                        CreateSpec("sg-key", "security-group", ("vpc-key",)),
                    ],
                )
                manifest = manifests.load(root, run_id)
                self.assertEqual(
                    [(name, kind) for name, kind in events],
                    [("create", "vpc"), ("create", "subnet"), ("create", "security-group")],
                )
                delete_events = []
                handlers["vpc"].events = delete_events
                handlers["subnet"].events = delete_events
                handlers["security-group"].events = delete_events
                executor.change(
                    Mock(region_name="us-east-1"), root, manifest, manifest["resources"], "delete"
                )
                self.assertEqual(
                    delete_events,
                    [("delete", "security-group"), ("delete", "subnet"), ("delete", "vpc")],
                )

    def test_missing_vpc_dependency_fails_before_manifest_or_aws_identity_check(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard") as guard:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "exactly one VPC dependency"):
                executor.create(
                    Mock(region_name="us-east-1"), root, ["subnet"], {},
                    plan=[CreateSpec("subnet-key", "subnet")],
                )
            self.assertEqual(manifests.inventory(root) if root.exists() else [], [])
            guard.assert_not_called()

    def test_ambiguous_create_stays_creating_without_retry(self):
        handler = Mock()
        handler.create.side_effect = EndpointConnectionError(endpoint_url="https://ec2.test")
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(registry.HANDLERS, {"vpc": handler}, clear=True), \
                patch("aws_cli.executor.guard", return_value={
                    "Account": "325880643273", "Arn": "test-arn"
                }):
            root = Path(directory)
            with self.assertRaises(EndpointConnectionError):
                executor.create(Mock(region_name="us-east-1"), root, ["vpc"], {})
            manifest = manifests.inventory(root)[0]
            self.assertEqual(manifest["resources"][0]["status"], "CREATING")
            self.assertIsNone(manifest["resources"][0]["id"])
            handler.create.assert_called_once()

    def test_partial_initialization_is_checkpointed_and_deletion_stays_pending(self):
        events = []
        resources = {}
        vpc_handler = self.TrackedHandler("vpc", events, resources)
        handler = self.TrackedHandler("security-group", events, resources)
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(registry.HANDLERS, {
                    "vpc": vpc_handler, "security-group": handler
                }, clear=True), \
                patch("aws_cli.executor.guard", return_value={
                    "Account": "325880643273", "Arn": "test-arn"
                }):
            root = Path(directory)

            def fail_after_checkpoint(session, resource_id, identity, dependencies):
                manifest = manifests.inventory(root)[0]
                created = manifest["resources"][1]
                if created["status"] != "UNVERIFIED" or created["id"] != resource_id:
                    raise AssertionError("Creation receipt was not checkpointed before initialization.")
                raise RuntimeError("initialization failed")

            handler.initialize = Mock(side_effect=fail_after_checkpoint)
            with self.assertRaisesRegex(RuntimeError, "initialization failed"):
                executor.create(
                    Mock(region_name="us-east-1"), root,
                    ["vpc", "security-group"], {},
                    plan=[
                        CreateSpec("vpc-key", "vpc"),
                        CreateSpec("sg-key", "security-group", ("vpc-key",)),
                    ],
                )
            manifest = manifests.inventory(root)[0]
            resource = manifest["resources"][1]
            self.assertEqual(resource["status"], "UNVERIFIED")
            self.assertEqual(resource["id"], "security-group-id")
            handler.initialize.side_effect = None
            handler.initialize.return_value = None
            self.assertFalse(executor.recover(
                Mock(region_name="us-east-1"), root, manifest["run_id"]
            )[1])
            manifest = manifests.load(root, manifest["run_id"])
            handler.delete = Mock()
            with self.assertRaisesRegex(ValueError, "Deletion is pending"):
                executor.change(
                    Mock(region_name="us-east-1"), root, manifest,
                    manifest["resources"], "delete",
                )
            saved = manifests.load(root, manifest["run_id"])
            self.assertEqual(saved["resources"][1]["status"], "DELETE_PENDING")
            handler.delete.assert_called_once()


class DhcpLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.session = Mock(region_name="us-east-1")
        self.session.client.return_value = self.client
        self.events = []
        self.resources = {}
        self.vpc_handler = DependencyExecutionTests.TrackedHandler(
            "vpc", self.events, self.resources
        )
        self.associated = "dopt-original"
        self.dhcp_tags = {}
        self.exists = True
        self.client.describe_vpcs.side_effect = lambda **kwargs: {"Vpcs": [{
            "VpcId": "vpc-id", "CidrBlock": "10.0.0.0/16", "IsDefault": False,
            "State": "available", "DhcpOptionsId": self.associated,
        }]}
        self.client.create_dhcp_options.side_effect = self.create_dhcp
        self.client.describe_dhcp_options.side_effect = self.describe_dhcp
        self.client.associate_dhcp_options.side_effect = self.associate
        self.client.delete_dhcp_options.side_effect = self.delete
        self.guard = patch("aws_cli.executor.guard", return_value={
            "Account": "325880643273", "Arn": "test-arn"
        })
        self.handlers = patch.dict(registry.HANDLERS, {
            "vpc": self.vpc_handler, "dhcp-options": DhcpOptionsHandler(),
        }, clear=True)
        self.guard.start()
        self.handlers.start()
        self.addCleanup(self.guard.stop)
        self.addCleanup(self.handlers.stop)

    def create_dhcp(self, **kwargs):
        self.assertEqual(kwargs["DhcpConfigurations"], [
            {"Key": "domain-name-servers", "Values": ["AmazonProvidedDNS"]}
        ])
        self.dhcp_tags = {tag["Key"]: tag["Value"]
                          for tag in kwargs["TagSpecifications"][0]["Tags"]}
        self.assertTrue(self.dhcp_tags["Name"].startswith("aws-resource-"))
        self.events.append(("create", "dhcp-options"))
        return {"DhcpOptions": {"DhcpOptionsId": "dopt-new"}}

    def describe_dhcp(self, DhcpOptionsIds):
        resource_id = DhcpOptionsIds[0]
        if resource_id == "dopt-original":
            return {"DhcpOptions": [{"DhcpOptionsId": resource_id}]}
        if not self.exists:
            return {"DhcpOptions": []}
        return {"DhcpOptions": [{
            "DhcpOptionsId": resource_id,
            "DhcpConfigurations": [{
                "Key": "domain-name-servers", "Values": [{"Value": "AmazonProvidedDNS"}]
            }],
            "Tags": [{"Key": key, "Value": value} for key, value in self.dhcp_tags.items()],
        }]}

    def associate(self, DhcpOptionsId, VpcId):
        self.assertEqual(VpcId, "vpc-id")
        self.events.append(("associate", DhcpOptionsId))
        self.associated = DhcpOptionsId

    def delete(self, DhcpOptionsId):
        self.assertEqual(DhcpOptionsId, "dopt-new")
        self.assertEqual(self.associated, "dopt-original")
        self.events.append(("delete", "dhcp-options"))
        self.exists = False

    def create_run(self, root):
        return executor.create(
            self.session, root, ["vpc", "dhcp-options"], {},
            plan=[CreateSpec("vpc-key", "vpc"),
                  CreateSpec("dhcp-key", "dhcp-options", ("vpc-key",))],
        )

    def test_creation_tagging_restoration_and_dependency_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_id = self.create_run(root)
            manifest = manifests.load(root, run_id)
            self.assertEqual(self.associated, "dopt-new")
            identity = json.loads(manifest["resources"][1]["creation_identity"])
            self.assertEqual(identity["PreviousDhcpOptionsId"], "dopt-original")

            def create_tags(Resources, Tags):
                self.dhcp_tags.update({tag["Key"]: tag["Value"] for tag in Tags})
            self.client.create_tags.side_effect = create_tags
            executor.change(self.session, root, manifest, manifest["resources"], "tag",
                            {"purpose": "validation"})
            self.assertEqual(self.dhcp_tags["purpose"], "validation")
            manifest = manifests.load(root, run_id)
            executor.change(self.session, root, manifest, manifest["resources"], "delete")
            self.assertEqual(self.events, [
                ("create", "vpc"), ("create", "dhcp-options"), ("associate", "dopt-new"),
                ("associate", "dopt-original"), ("delete", "dhcp-options"), ("delete", "vpc"),
            ])
            self.assertTrue(all(item["status"] == "DELETED"
                                for item in manifests.load(root, run_id)["resources"]))

    def test_uncertain_association_is_not_retried_and_success_can_be_recovered(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def associate_then_fail(DhcpOptionsId, VpcId):
                self.associate(DhcpOptionsId, VpcId)
                raise EndpointConnectionError(endpoint_url="https://ec2.test")
            self.client.associate_dhcp_options.side_effect = associate_then_fail
            with self.assertRaises(EndpointConnectionError):
                self.create_run(root)
            manifest = manifests.inventory(root)[0]
            self.assertEqual(manifest["resources"][1]["status"], "ASSOCIATE_PENDING")
            results, unresolved = executor.recover(self.session, root, manifest["run_id"])
            self.assertFalse(unresolved, results)
            self.client.associate_dhcp_options.assert_called_once()
            self.assertEqual(manifests.load(root, manifest["run_id"])["resources"][1]["status"], "ACTIVE")

    def test_interrupted_restoration_can_be_verified_without_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_id = self.create_run(root)
            manifest = manifests.load(root, run_id)
            def restore_then_fail(DhcpOptionsId, VpcId):
                self.associate(DhcpOptionsId, VpcId)
                raise EndpointConnectionError(endpoint_url="https://ec2.test")
            self.client.associate_dhcp_options.side_effect = restore_then_fail
            with self.assertRaises(EndpointConnectionError):
                executor.change(self.session, root, manifest, manifest["resources"], "delete")
            results, unresolved = executor.recover(self.session, root, run_id)
            self.assertFalse(unresolved, results)
            self.assertEqual(self.client.associate_dhcp_options.call_count, 2)
            manifest = manifests.load(root, run_id)
            self.assertEqual(manifest["resources"][1]["status"], "ACTIVE")
            executor.change(self.session, root, manifest, manifest["resources"], "delete")
            self.assertEqual(self.client.associate_dhcp_options.call_count, 2)
            self.client.delete_dhcp_options.assert_called_once_with(DhcpOptionsId="dopt-new")

    def test_uncertain_association_without_confirmation_remains_pending(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.client.associate_dhcp_options.side_effect = EndpointConnectionError(
                endpoint_url="https://ec2.test"
            )
            with self.assertRaises(EndpointConnectionError):
                self.create_run(root)
            manifest = manifests.inventory(root)[0]
            _, unresolved = executor.recover(self.session, root, manifest["run_id"])
            self.assertTrue(unresolved)
            self.assertEqual(manifests.load(root, manifest["run_id"])["resources"][1]["status"],
                             "ASSOCIATE_PENDING")
            self.client.associate_dhcp_options.assert_called_once()

    def test_uncertain_restoration_stops_delete_and_is_not_retried(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_id = self.create_run(root)
            manifest = manifests.load(root, run_id)
            self.client.associate_dhcp_options.side_effect = EndpointConnectionError(
                endpoint_url="https://ec2.test"
            )
            with self.assertRaises(EndpointConnectionError):
                executor.change(self.session, root, manifest, manifest["resources"], "delete")
            manifest = manifests.load(root, run_id)
            self.assertEqual(manifest["resources"][1]["status"], "RESTORE_PENDING")
            _, unresolved = executor.recover(self.session, root, run_id)
            self.assertTrue(unresolved)
            self.assertEqual(self.client.associate_dhcp_options.call_count, 2)
            self.client.delete_dhcp_options.assert_not_called()
            self.assertIn("vpc-id", self.resources)

    def test_changed_association_refuses_restoration_and_delete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_id = self.create_run(root)
            self.associated = "dopt-unrelated"
            manifest = manifests.load(root, run_id)
            with self.assertRaisesRegex(ValueError, "association changed"):
                executor.change(self.session, root, manifest, manifest["resources"], "delete")
            self.client.delete_dhcp_options.assert_not_called()
            self.assertIn("vpc-id", self.resources)

    def test_missing_original_dhcp_options_prevents_restoration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_id = self.create_run(root)
            def describe(DhcpOptionsIds):
                if DhcpOptionsIds == ["dopt-original"]:
                    return {"DhcpOptions": []}
                return self.describe_dhcp(DhcpOptionsIds)
            self.client.describe_dhcp_options.side_effect = describe
            manifest = manifests.load(root, run_id)
            with self.assertRaisesRegex(ValueError, "previous DHCP options are absent"):
                executor.change(self.session, root, manifest, manifest["resources"], "delete")
            self.client.delete_dhcp_options.assert_not_called()
            self.assertEqual(self.associated, "dopt-new")

    def test_missing_vpc_fails_before_aws_identity_check(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.executor.guard") as guard:
            with self.assertRaisesRegex(ValueError, "exactly one VPC dependency"):
                executor.create(self.session, Path(directory), ["dhcp-options"], {})
            guard.assert_not_called()
            self.client.create_dhcp_options.assert_not_called()

    def test_default_vpc_is_rejected_before_creation(self):
        self.client.describe_vpcs.side_effect = None
        self.client.describe_vpcs.return_value = {"Vpcs": [{
            "VpcId": "vpc-id", "IsDefault": True, "State": "available",
            "DhcpOptionsId": "dopt-original",
        }]}
        with self.assertRaisesRegex(ValueError, "default"):
            DhcpOptionsHandler().create(
                self.session, "aws-resource-test", TAGS,
                {"vpc-key": Dependency("vpc", "vpc-id")},
            )
        self.client.create_dhcp_options.assert_not_called()
        self.client.associate_dhcp_options.assert_not_called()

    def test_changed_dhcp_configuration_refuses_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_id = self.create_run(root)
            self.client.describe_dhcp_options.return_value = {"DhcpOptions": [{
                "DhcpOptionsId": "dopt-new",
                "DhcpConfigurations": [{"Key": "domain-name-servers",
                                        "Values": [{"Value": "10.0.0.1"}]}],
                "Tags": [{"Key": key, "Value": value} for key, value in self.dhcp_tags.items()],
            }]}
            self.client.describe_dhcp_options.side_effect = None
            manifest = manifests.load(root, run_id)
            with self.assertRaisesRegex(ValueError, "identity has changed"):
                executor.change(self.session, root, manifest, manifest["resources"], "delete")
            self.client.delete_dhcp_options.assert_not_called()
            self.assertEqual(self.associated, "dopt-new")

    def test_delete_stays_pending_until_absence_is_confirmed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_id = self.create_run(root)
            self.client.delete_dhcp_options.side_effect = lambda **kwargs: None
            manifest = manifests.load(root, run_id)
            with self.assertRaisesRegex(ValueError, "Deletion is pending"):
                executor.change(self.session, root, manifest, manifest["resources"], "delete")
            self.assertEqual(manifests.load(root, run_id)["resources"][1]["status"], "DELETE_PENDING")
            self.assertIn("vpc-id", self.resources)


if __name__ == "__main__":
    unittest.main()
