"""Offline tests for the EKS control-plane bundle."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError
from botocore.session import get_session
from botocore.validate import validate_parameters

from aws_cli import eks_executor, executor, manifests, registry
from aws_cli.cli import main
from aws_cli.handlers.eks import EKSClusterHandler, verify_roles
from aws_cli.models import CreatedResource

ACCOUNT = "325880643273"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/eks-cluster-role"


def not_found(code, operation):
    return ClientError({"Error": {"Code": code}}, operation)


class Network:
    def __init__(self, kind, events):
        self.kind, self.events = kind, events
        self.resources = {}
        self.counter = 0

    def create(self, session, name, tags, dependencies):
        self.counter += 1
        rid = f"{self.kind}-{self.counter}"
        self.resources[rid] = dict(tags)
        return CreatedResource(rid, rid)

    def create_in_zone(self, session, name, tags, dependencies, zone, cidr):
        return self.create(session, name, tags, dependencies)

    def verify_zone(self, session, rid, zone):
        pass

    def exists(self, session, rid):
        return rid in self.resources

    def matches_identity(self, session, rid, identity):
        return rid == identity and rid in self.resources

    def read_tags(self, session, rid):
        return dict(self.resources[rid])

    def update_tags(self, session, rid, changes):
        for key, value in changes.items():
            if value is None:
                self.resources[rid].pop(key, None)
            else:
                self.resources[rid][key] = value

    def delete(self, session, rid):
        self.events.append(self.kind)
        del self.resources[rid]


class EC2:
    def __init__(self):
        self.cluster = None
        self.group_present = True
        self.interface_present = True
        self.egress = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]

    def modify_vpc_attribute(self, **kwargs):
        self.dns_request = kwargs

    def describe_vpc_attribute(self, VpcId, Attribute):
        return {Attribute[0].upper() + Attribute[1:]: {"Value": True}}

    def describe_vpcs(self, VpcIds):
        return {"Vpcs": [{"VpcId": VpcIds[0], "DhcpOptionsId": "dopt-1"}]}

    def describe_dhcp_options(self, DhcpOptionsIds):
        return {"DhcpOptions": [{"DhcpOptionsId": DhcpOptionsIds[0], "DhcpConfigurations": [
            {"Key": "domain-name-servers", "Values": [{"Value": "AmazonProvidedDNS"}]}]}]}

    def describe_security_groups(self, GroupIds):
        if not self.group_present:
            raise not_found("InvalidGroup.NotFound", "DescribeSecurityGroups")
        name = self.cluster["name"]
        return {"SecurityGroups": [{"GroupId": "sg-generated", "VpcId": "vpc-1",
                                   "GroupName": f"eks-cluster-sg-{name}-123",
                                   "Tags": [{"Key": "aws:eks:cluster-name", "Value": name}],
                                   "IpPermissions": [], "IpPermissionsEgress": self.egress}]}

    def revoke_security_group_egress(self, **kwargs):
        self.egress = []

    def describe_network_interfaces(self, **kwargs):
        if not self.interface_present:
            raise not_found("InvalidNetworkInterfaceID.NotFound", "DescribeNetworkInterfaces")
        return {"NetworkInterfaces": [{"NetworkInterfaceId": "eni-generated", "VpcId": "vpc-1",
                                      "SubnetId": "subnet-1", "RequesterManaged": True,
                                      "Description": f"Amazon EKS {self.cluster['name']}"}]}


class EKS:
    def __init__(self, ec2, events):
        self.ec2, self.events = ec2, events
        self.cluster = None
        self.tags = {}
        self.fail_create = False
        self.fail_delete = False
        self.external_nodegroups = []
        self.pending = False
        self.omit_token = False

    def create_cluster(self, **request):
        self.request = request
        validate_parameters(request, get_session().get_service_model("eks").operation_model(
            "CreateCluster").input_shape)
        if self.fail_create:
            raise TimeoutError("unknown creation outcome")
        name = request["name"]
        self.tags = dict(request["tags"])
        self.cluster = {"name": name, "arn": f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/{name}",
                        "createdAt": datetime(2030, 1, 1, tzinfo=timezone.utc),
                        "clientRequestToken": request["clientRequestToken"], "roleArn": request["roleArn"],
                        "status": "CREATING" if self.pending else "ACTIVE",
                        "resourcesVpcConfig": {**request["resourcesVpcConfig"], "vpcId": "vpc-1",
                                               "clusterSecurityGroupId": "sg-generated"}}
        self.ec2.cluster = self.cluster
        if self.omit_token:
            del self.cluster["clientRequestToken"]
        return {"cluster": self.cluster.copy(), "ResponseMetadata": {"RequestId": "request-1"}}

    def describe_cluster(self, name):
        if self.cluster is None:
            raise not_found("ResourceNotFoundException", "DescribeCluster")
        return {"cluster": self.cluster.copy()}

    def list_tags_for_resource(self, resourceArn):
        return {"tags": dict(self.tags)}

    def tag_resource(self, resourceArn, tags):
        self.tags.update(tags)

    def untag_resource(self, resourceArn, tagKeys):
        for key in tagKeys:
            self.tags.pop(key, None)

    def list_nodegroups(self, **kwargs):
        return {"nodegroups": self.external_nodegroups}

    def list_fargate_profiles(self, **kwargs):
        return {"fargateProfileNames": []}

    def list_addons(self, **kwargs):
        return {"addons": []}

    def list_capabilities(self, **kwargs):
        return {"capabilities": []}

    def delete_cluster(self, name):
        self.events.append("eks-cluster")
        if self.fail_delete:
            raise TimeoutError("unknown delete outcome")
        self.cluster = None
        self.ec2.group_present = False
        self.ec2.interface_present = False


class EKSLifecycleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.events = []
        self.clock = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.ec2 = EC2()
        self.eks = EKS(self.ec2, self.events)
        self.session = Mock(region_name="us-east-1")
        self.session.client.side_effect = lambda name, **kwargs: {"ec2": self.ec2, "eks": self.eks}[name]
        self.networks = {kind: Network(kind, self.events) for kind in ("vpc", "subnet", "security-group")}
        self.config = {"role_arn": ROLE, "accept_risks": True, "accept_cost": True}
        patches = [
            patch.dict(registry.HANDLERS, {**registry.HANDLERS, **self.networks}),
            patch("aws_cli.executor.guard", return_value={"Account": ACCOUNT, "Arn": "test"}),
            patch("aws_cli.eks_executor.verify_roles", return_value={"role_id": "role", "service_role_id": "slr"}),
            patch.object(executor.ApplicationLoadBalancerHandler, "availability_zones",
                         return_value=["us-east-1a", "us-east-1b"]),
            patch.object(executor, "now", side_effect=lambda: self.clock.isoformat()),
            patch.object(executor, "monotonic", side_effect=lambda: self.clock.timestamp()),
            patch.object(executor, "sleep", side_effect=self.advance),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def advance(self, seconds):
        self.clock += timedelta(seconds=seconds)

    def create_run(self):
        plan = eks_executor.plan_for()
        with redirect_stdout(io.StringIO()):
            run = executor.create(self.session, self.root, [item.kind for item in plan], {},
                                  plan=plan, bundle=self.config)
        return manifests.load(self.root, run)

    def test_create_tag_delete_with_recorded_network(self):
        manifest = self.create_run()
        parent = manifest["resources"][-1]
        self.assertEqual(parent["generated_children"],
                         {"security_group": "sg-generated", "network_interfaces": ["eni-generated"]})
        self.assertEqual([{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}], self.ec2.egress)
        self.assertEqual(False, self.eks.request["resourcesVpcConfig"]["endpointPublicAccess"])
        self.assertEqual(True, self.eks.request["resourcesVpcConfig"]["endpointPrivateAccess"])
        self.assertEqual(False, self.eks.request["bootstrapSelfManagedAddons"])
        executor.change(self.session, self.root, manifest, manifest["resources"], "tag", {"purpose": "test"})
        self.assertEqual("test", self.eks.tags["purpose"])
        for item in manifest["resources"][:-1]:
            self.assertNotIn("purpose", self.networks[item["type"]].resources[item["id"]])
        manifest = manifests.load(self.root, manifest["run_id"])
        executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        self.assertEqual(["eks-cluster", "security-group", "subnet", "subnet", "vpc"], self.events)
        self.assertTrue(all(item["status"] == "DELETION_ASSUMED"
                            for item in manifests.load(self.root, manifest["run_id"])["resources"]))

    def test_creation_without_echoed_token_still_checks_lifecycle(self):
        self.eks.omit_token = True
        manifest = self.create_run()
        executor.change(self.session, self.root, manifest, manifest["resources"], "tag", {"purpose": "test"})
        self.assertEqual("test", self.eks.tags["purpose"])
        self.eks.cluster["clientRequestToken"] = "different"
        with self.assertRaisesRegex(ValueError, "identity"):
            executor.change(self.session, self.root, manifest, manifest["resources"], "tag", {"purpose": "other"})

    def test_reconcile_requires_matching_cloudtrail_and_preserves_generated_group(self):
        self.eks.omit_token = True
        manifest = self.create_run()
        parent = manifest["resources"][-1]
        event_id = "659c89c0-0666-4025-8804-3c8288e57c95"
        result = dict(self.eks.cluster, createdAt=self.eks.cluster["createdAt"].timestamp())
        event = {"eventID": event_id, "eventName": "CreateCluster", "eventSource": "eks.amazonaws.com",
                 "awsRegion": "us-east-1", "eventTime": self.clock.isoformat(), "requestID": "request-1",
                 "userIdentity": {"arn": "test", "accountId": ACCOUNT},
                 "requestParameters": self.eks.request, "responseElements": {"cluster": result}}
        trail = Mock()
        trail.lookup_events.return_value = {"Events": [{"EventId": event_id, "CloudTrailEvent": json.dumps(event)}]}
        self.session.client.side_effect = lambda name, **kwargs: {
            "ec2": self.ec2, "eks": self.eks, "cloudtrail": trail}[name]
        parent.update(status="UNVERIFIED", created=False)
        parent.pop("creation_identity")
        parent.pop("generated_children")
        manifests.save(self.root, manifest)
        self.ec2.egress = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        event["requestParameters"] = {**self.eks.request, "clientRequestToken": "different"}
        trail.lookup_events.return_value["Events"][0]["CloudTrailEvent"] = json.dumps(event)
        with self.assertRaisesRegex(ValueError, "does not match"):
            eks_executor.reconcile_creation(self.session, self.root, manifest["run_id"], event_id)
        self.assertFalse(manifests.load(self.root, manifest["run_id"])["resources"][-1]["created"])
        self.assertTrue(self.ec2.egress)
        event["requestParameters"] = self.eks.request
        trail.lookup_events.return_value["Events"][0]["CloudTrailEvent"] = json.dumps(event)
        eks_executor.reconcile_creation(self.session, self.root, manifest["run_id"], event_id)
        saved = manifests.load(self.root, manifest["run_id"])
        self.assertEqual("ACTIVE", saved["resources"][-1]["status"])
        self.assertTrue(self.ec2.egress)
        parent = saved["resources"][-1]
        identity = json.loads(parent["creation_identity"])
        identity["created_at"] = datetime.fromisoformat(identity["created_at"]).astimezone(
            timezone(timedelta(hours=5, minutes=30))).isoformat()
        parent.update(status="UNVERIFIED", creation_identity=json.dumps(identity, sort_keys=True))
        manifests.save(self.root, saved)
        eks_executor.reconcile_creation(self.session, self.root, manifest["run_id"], event_id)
        saved = manifests.load(self.root, manifest["run_id"])
        executor.change(self.session, self.root, saved, saved["resources"], "tag", {"purpose": "test"})
        self.assertEqual("test", self.eks.tags["purpose"])

    def test_uncertain_prior_egress_change_blocks_recovery(self):
        manifest = self.create_run()
        parent = manifest["resources"][-1]
        parent["status"] = "UNVERIFIED"
        parent["generated_egress_pending"] = True
        manifests.save(self.root, manifest)
        with patch.object(self.ec2, "revoke_security_group_egress") as revoke:
            with self.assertRaisesRegex(ValueError, "uncertain"):
                eks_executor.reconcile_creation(self.session, self.root, manifest["run_id"],
                                               "659c89c0-0666-4025-8804-3c8288e57c95")
            revoke.assert_not_called()

    def test_recovery_requires_confirmation(self):
        manifest = self.create_run()
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session") as session, \
                patch("builtins.input", return_value="n"), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["status", "--run", manifest["run_id"], "--recover",
                                   "--eks-create-event", "659c89c0-0666-4025-8804-3c8288e57c95"]), 0)
        session.assert_not_called()

    def test_cli_create_tag_delete_and_explicit_cost_confirmation(self):
        create = ["create", "--types", "eks-cluster", "--eks-role-arn", ROLE,
                  "--accept-eks-risks", "--yes"]
        with patch("aws_cli.cli.create_session") as session, \
                patch("builtins.input", return_value="n"), redirect_stdout(io.StringIO()):
            self.assertEqual(main(create), 0)
        session.assert_not_called()
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main([*create, "--confirm-eks-cost"]), 0, errors.getvalue())
            run = manifests.inventory(self.root)[0]["run_id"]
            self.assertEqual(main(["tag", "--run", run, "--set", "purpose=test", "--yes"]), 0,
                             errors.getvalue())
            self.assertEqual(main(["delete", "--run", run, "--yes"]), 0, errors.getvalue())
        self.assertEqual(["eks-cluster", "security-group", "subnet", "subnet", "vpc"], self.events)

    def test_missing_approval_and_prerequisite_failure_create_nothing(self):
        plan = eks_executor.plan_for()
        with self.assertRaisesRegex(ValueError, "cost approval"):
            executor.create(self.session, self.root, [item.kind for item in plan], {},
                            plan=plan, bundle={**self.config, "accept_cost": False})
        with patch("aws_cli.eks_executor.verify_roles", side_effect=ValueError("role missing")):
            with self.assertRaisesRegex(ValueError, "role missing"):
                self.create_run()
        self.assertEqual([], list(self.root.glob("*.json")))

    def test_timeout_and_unknown_creation_remain_pending(self):
        for mode in ("pending", "fail_create"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                self.root = Path(temp)
                setattr(self.eks, mode, True)
                with self.assertRaises((ValueError, TimeoutError)):
                    self.create_run()
                parent = manifests.inventory(self.root)[0]["resources"][-1]
                self.assertEqual("UNVERIFIED" if mode == "pending" else "CREATING", parent["status"])
                self.assertFalse(any(event == "eks-cluster" for event in self.events))
                setattr(self.eks, mode, False)

    def test_changed_identity_or_external_nodegroup_blocks_delete(self):
        manifest = self.create_run()
        self.eks.cluster["roleArn"] = "different"
        with self.assertRaisesRegex(ValueError, "identity"):
            executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        self.eks.cluster["roleArn"] = ROLE
        self.eks.external_nodegroups = ["external"]
        with self.assertRaisesRegex(ValueError, "dependent resources"):
            executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        self.assertEqual([], self.events)

    def test_vpc_without_amazon_dns_blocks_cluster_creation(self):
        with patch.object(self.ec2, "describe_dhcp_options", return_value={"DhcpOptions": [
                {"DhcpOptionsId": "dopt-1", "DhcpConfigurations": []}]}):
            with self.assertRaisesRegex(ValueError, "AmazonProvidedDNS"):
                self.create_run()
        self.assertIsNone(self.eks.cluster)
        saved = manifests.inventory(self.root)[0]
        self.assertNotEqual("ACTIVE", saved["resources"][0]["status"])

    def test_unknown_delete_is_not_retried_or_cascaded(self):
        manifest = self.create_run()
        self.eks.fail_delete = True
        with self.assertRaises(TimeoutError):
            executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        pending = manifests.load(self.root, manifest["run_id"])
        with self.assertRaisesRegex(ValueError, "unknown"):
            executor.change(self.session, self.root, pending, pending["resources"], "delete")
        self.assertEqual(["eks-cluster"], self.events)

    def test_acknowledged_delete_timeout_preserves_network(self):
        manifest = self.create_run()
        def accepted_but_pending(name):
            self.events.append("eks-cluster")
        with patch.object(self.eks, "delete_cluster", side_effect=accepted_but_pending):
            with self.assertRaisesRegex(ValueError, "remains pending"):
                executor.change(self.session, self.root, manifest, manifest["resources"], "delete")
        saved = manifests.load(self.root, manifest["run_id"])
        self.assertEqual("DELETE_PENDING", saved["resources"][-1]["status"])
        self.assertTrue(saved["resources"][-1]["delete_acknowledged"])
        self.assertTrue(all(item["status"] == "ACTIVE" for item in saved["resources"][:-1]))
        self.assertEqual(["eks-cluster"], self.events)
        self.eks.cluster = None
        self.ec2.group_present = False
        self.ec2.interface_present = False
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(["delete", "--run", manifest["run_id"], "--yes"]), 0, errors.getvalue())
        self.assertEqual(["eks-cluster", "security-group", "subnet", "subnet", "vpc"], self.events)

    def test_role_changed_before_cluster_cancels_and_cleans_network(self):
        with patch("aws_cli.eks_executor.verify_roles",
                   side_effect=[{"role_id": "first", "service_role_id": "slr"},
                                {"role_id": "replaced", "service_role_id": "slr"}]):
            with self.assertRaisesRegex(ValueError, "role changed"):
                self.create_run()
        pending = manifests.inventory(self.root)[0]
        results, unresolved = executor.recover(self.session, self.root, pending["run_id"])
        self.assertTrue(unresolved)
        self.assertTrue(any("unstarted operation cancelled" in result for result in results))
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(["delete", "--run", pending["run_id"], "--yes"]), 0, errors.getvalue())
        self.assertEqual(["security-group", "subnet", "subnet", "vpc"], self.events)

    def test_changed_generated_network_blocks_tag_and_delete(self):
        manifest = self.create_run()
        self.ec2.cluster = dict(self.ec2.cluster, name="different")
        for operation in ("tag", "delete"):
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(ValueError, "identity"):
                    executor.change(self.session, self.root, manifest, manifest["resources"],
                                    operation, {"purpose": "test"} if operation == "tag" else None)
        self.assertEqual([], self.events)

    def test_generated_eni_absence_checks_each_recorded_id(self):
        parent = {"generated_children": {"security_group": "sg-generated",
                                         "network_interfaces": ["eni-missing", "eni-present"]}}
        self.ec2.group_present = False
        def describe(NetworkInterfaceIds):
            if NetworkInterfaceIds == ["eni-missing"]:
                raise not_found("InvalidNetworkInterfaceID.NotFound", "DescribeNetworkInterfaces")
            return {"NetworkInterfaces": [{"NetworkInterfaceId": "eni-present"}]}
        with patch.object(self.ec2, "describe_network_interfaces", side_effect=describe):
            self.assertFalse(eks_executor._generated_absent(self.session, parent))


class EKSRoleTests(unittest.TestCase):
    def test_existing_role_and_service_role_policy_are_checked(self):
        iam = Mock()
        trust = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                "Principal": {"Service": "eks.amazonaws.com"}}]}
        role = {"Arn": ROLE, "RoleName": "eks-cluster-role", "RoleId": "AROA123",
                "AssumeRolePolicyDocument": trust}
        service = {"Arn": f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/eks.amazonaws.com/AWSServiceRoleForAmazonEKS",
                   "RoleName": "AWSServiceRoleForAmazonEKS", "RoleId": "AROA456",
                   "Path": "/aws-service-role/eks.amazonaws.com/", "AssumeRolePolicyDocument": trust}
        iam.get_role.side_effect = lambda RoleName: {
            "Role": role if RoleName == "eks-cluster-role" else service}
        def policies(RoleName):
            arn = ("arn:aws:iam::aws:policy/AmazonEKSClusterPolicy" if RoleName == "eks-cluster-role"
                   else "arn:aws:iam::aws:policy/aws-service-role/AmazonEKSServiceRolePolicy")
            return {"AttachedPolicies": [{"PolicyArn": arn}], "IsTruncated": False}
        iam.list_attached_role_policies.side_effect = policies
        session = Mock()
        session.client.return_value = iam
        self.assertEqual({"role_id": "AROA123", "service_role_id": "AROA456"},
                         verify_roles(session, ROLE))
        iam.list_attached_role_policies.side_effect = lambda RoleName: (
            policies(RoleName) if RoleName == "eks-cluster-role" else
            {"AttachedPolicies": [], "IsTruncated": False})
        with self.assertRaisesRegex(ValueError, "service-linked role policy"):
            verify_roles(session, ROLE)

    def test_missing_service_role_fails_closed(self):
        iam = Mock()
        role = {"Arn": ROLE, "RoleName": "eks-cluster-role", "RoleId": "AROA123",
                "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow",
                    "Action": "sts:AssumeRole", "Principal": {"Service": "eks.amazonaws.com"}}]}}
        iam.get_role.side_effect = [{"Role": role}, not_found("NoSuchEntity", "GetRole")]
        iam.list_attached_role_policies.return_value = {"AttachedPolicies": [
            {"PolicyArn": "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"}], "IsTruncated": False}
        session = Mock()
        session.client.return_value = iam
        with self.assertRaises(ClientError):
            verify_roles(session, ROLE)
        iam.create_role.assert_not_called()


if __name__ == "__main__":
    unittest.main()
