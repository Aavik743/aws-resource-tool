"""Offline lifecycle and dependency tests for Route 53 resources."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError

from aws_cli import executor, manifests, registry, route53_executor
from aws_cli.handlers.elb_v2 import ApplicationLoadBalancerHandler
from aws_cli.handlers.route53 import (
    HealthCheckHandler,
    HostedZoneHandler,
    ResolverEndpointHandler,
    ResolverSecurityGroupHandler,
    validate_resolver,
)
from aws_cli.models import CreatedResource

ACCOUNT = "325880643273"
OWNER = {"team": "omnitrix", "managed-by": "aws-resource-tool",
         "created-by": "test", "run-id": "test-run"}


class Route53Client:
    def __init__(self):
        self.zones = {}
        self.health_checks = {}
        self.tags = {}
        self.events = []
        self.next_zone = 0
        self.next_health_check = 0

    def create_hosted_zone(self, **params):
        self.events.append("create-zone")
        self.next_zone += 1
        resource_id = f"Z{self.next_zone:013d}"
        zone = {
            "Id": f"/hostedzone/{resource_id}", "Name": params["Name"],
            "CallerReference": params["CallerReference"],
            "Config": {"PrivateZone": True},
        }
        self.zones[resource_id] = {"zone": zone, "vpcs": [params["VPC"]]}
        return {
            "HostedZone": zone,
            "ChangeInfo": {"Id": "/change/C-ZONE", "Status": "PENDING"},
            "VPC": params["VPC"],
        }

    def get_hosted_zone(self, **params):
        if params["Id"] not in self.zones:
            raise ClientError({"Error": {"Code": "NoSuchHostedZone"}}, "GetHostedZone")
        entry = self.zones[params["Id"]]
        return {"HostedZone": entry["zone"], "VPCs": list(entry["vpcs"])}

    def list_tags_for_resource(self, **params):
        return {"ResourceTagSet": {"Tags": [
            {"Key": key, "Value": value}
            for key, value in self.tags.get(params["ResourceId"], {}).items()
        ]}}

    def change_tags_for_resource(self, **params):
        self.events.append("tag")
        tags = self.tags.setdefault(params["ResourceId"], {})
        for item in params.get("AddTags", []):
            tags[item["Key"]] = item["Value"]
        for key in params.get("RemoveTagKeys", []):
            tags.pop(key, None)

    def get_change(self, **_params):
        return {"ChangeInfo": {"Status": "INSYNC"}}

    def get_dnssec(self, **_params):
        raise ClientError({"Error": {"Code": "InvalidArgument"}}, "GetDNSSEC")

    def list_resource_record_set_protections(self, **_params):
        return {"ResourceRecordSetProtections": []}

    def list_resource_record_sets(self, **params):
        entry = self.zones[params["HostedZoneId"]]
        name = entry["zone"]["Name"]
        return {"IsTruncated": False, "ResourceRecordSets": [
            {"Name": name, "Type": "SOA", "TTL": 900, "ResourceRecords": [{"Value": "ns"}]},
            {"Name": name, "Type": "NS", "TTL": 172800, "ResourceRecords": [{"Value": "ns"}]},
        ]}

    def disassociate_vpc_from_hosted_zone(self, **params):
        raise ClientError({"Error": {"Code": "LastVPCAssociation"}},
                          "DisassociateVPCFromHostedZone")

    def delete_hosted_zone(self, **params):
        self.events.append("delete-zone")
        self.zones.pop(params["Id"])
        return {"ChangeInfo": {"Id": "/change/C-DELETE"}}

    def create_health_check(self, **params):
        self.events.append("create-health-check")
        self.next_health_check += 1
        resource_id = f"hc-{self.next_health_check}"
        health_check = {
            "Id": resource_id, "CallerReference": params["CallerReference"],
            "HealthCheckConfig": params["HealthCheckConfig"],
        }
        self.health_checks[resource_id] = health_check
        return {"HealthCheck": health_check}

    def get_health_check(self, **params):
        if params["HealthCheckId"] not in self.health_checks:
            raise ClientError({"Error": {"Code": "NoSuchHealthCheck"}}, "GetHealthCheck")
        return {"HealthCheck": self.health_checks[params["HealthCheckId"]]}

    def delete_health_check(self, **params):
        self.events.append("delete-health-check")
        self.health_checks.pop(params["HealthCheckId"])


class ResolverClient:
    def __init__(self):
        self.endpoints = {}
        self.tags = {}
        self.events = []

    @staticmethod
    def arn(resource_id):
        return f"arn:aws:route53resolver:us-east-1:{ACCOUNT}:resolver-endpoint/{resource_id}"

    def create_resolver_endpoint(self, **params):
        self.events.append("create-resolver")
        endpoint = {
            "Id": "rslvr-in-123", "CreatorRequestId": params["CreatorRequestId"],
            "Arn": self.arn("rslvr-in-123"), "Name": params["Name"],
            "SecurityGroupIds": params["SecurityGroupIds"], "Direction": params["Direction"],
            "IpAddressCount": len(params["IpAddresses"]), "HostVPCId": "vpc-1",
            "Status": "OPERATIONAL",
        }
        self.endpoints[endpoint["Id"]] = {
            "endpoint": endpoint, "subnets": [item["SubnetId"] for item in params["IpAddresses"]],
        }
        self.tags[endpoint["Arn"]] = {tag["Key"]: tag["Value"] for tag in params["Tags"]}
        return {"ResolverEndpoint": endpoint}

    def get_resolver_endpoint(self, **params):
        entry = self.endpoints.get(params["ResolverEndpointId"])
        if entry is None:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetResolverEndpoint")
        return {"ResolverEndpoint": entry["endpoint"]}

    def list_resolver_endpoint_ip_addresses(self, **params):
        entry = self.endpoints.get(params["ResolverEndpointId"])
        if entry is None:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException"}},
                              "ListResolverEndpointIpAddresses")
        return {"IpAddresses": [{"SubnetId": subnet} for subnet in entry["subnets"]]}

    def list_tags_for_resource(self, **params):
        return {"Tags": [{"Key": key, "Value": value}
                         for key, value in self.tags[params["ResourceArn"]].items()]}

    def tag_resource(self, **params):
        self.events.append("tag-resolver")
        self.tags[params["ResourceArn"]].update(
            {tag["Key"]: tag["Value"] for tag in params["Tags"]})

    def untag_resource(self, **params):
        for key in params["TagKeys"]:
            self.tags[params["ResourceArn"]].pop(key, None)

    def delete_resolver_endpoint(self, **params):
        self.events.append("delete-resolver")
        self.endpoints[params["ResolverEndpointId"]]["endpoint"]["Status"] = "DELETING"
        return {"ResolverEndpoint": self.endpoints[params["ResolverEndpointId"]]["endpoint"]}


class OfflineSession:
    region_name = "us-east-1"

    def __init__(self):
        self.route53 = Route53Client()
        self.resolver = ResolverClient()
        self.calls = []

    def client(self, name, **kwargs):
        self.calls.append((name, kwargs))
        if name == "route53":
            return self.route53
        if name == "route53resolver":
            return self.resolver
        raise AssertionError(f"Unexpected client {name}")


class ManagedNetworkHandler:
    def __init__(self, kind, events):
        self.kind = kind
        self.events = events
        self.resources = {}

    def validate_plan_dependencies(self, kinds):
        expected = ["vpc"] if self.kind in ("subnet", route53_executor.SECURITY_GROUP_KIND) else []
        if kinds != expected:
            raise ValueError("Invalid network dependencies.")

    def create(self, session, name, tags, dependencies):
        return self._create(name, tags)

    def create_in_zone(self, session, name, tags, dependencies, zone, cidr):
        receipt = self._create(name, tags)
        self.resources[receipt.resource_id]["zone"] = zone
        self.resources[receipt.resource_id]["cidr"] = cidr
        return receipt

    def create_for_resolver(self, session, name, tags, dependencies, source_cidrs):
        receipt = self._create(name, tags)
        self.resources[receipt.resource_id]["source_cidrs"] = source_cidrs
        return receipt

    def _create(self, name, tags):
        resource_id = f"{self.kind}-{len(self.resources) + 1}"
        identity = f"identity:{resource_id}"
        self.resources[resource_id] = {"identity": identity, "tags": dict(tags), "name": name}
        self.events.append(f"create-{self.kind}")
        return CreatedResource(resource_id, identity)

    def initialize(self, *args):
        return None

    def verify_zone(self, session, resource_id, zone):
        if self.resources[resource_id]["zone"] != zone:
            raise ValueError("Availability Zone mismatch.")

    def matches_identity(self, session, resource_id, identity):
        item = self.resources.get(resource_id)
        return item is not None and item["identity"] == identity

    def read_tags(self, session, resource_id):
        return dict(self.resources[resource_id]["tags"])

    def update_tags(self, session, resource_id, changes):
        tags = self.resources[resource_id]["tags"]
        for key, value in changes.items():
            if value is None:
                tags.pop(key, None)
            else:
                tags[key] = value
        self.events.append(f"tag-{self.kind}")

    def delete(self, session, resource_id):
        self.events.append(f"delete-{self.kind}")
        self.resources.pop(resource_id)

    def exists(self, session, resource_id):
        return resource_id in self.resources


class Route53Tests(unittest.TestCase):
    def setUp(self):
        self.session = OfflineSession()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.events = []
        self.session.route53.events = self.events
        self.network = {
            kind: ManagedNetworkHandler(kind, self.events)
            for kind in ("vpc", "subnet", route53_executor.SECURITY_GROUP_KIND)
        }
        self.handlers = {
            **registry.HANDLERS,
            **self.network,
            "route53-hosted-zone": HostedZoneHandler(),
            "route53-health-check": HealthCheckHandler(),
            "route53-resolver-endpoint": ResolverEndpointHandler(),
        }
        self.patches = [
            patch.dict(registry.HANDLERS, self.handlers, clear=True),
            patch.dict(registry.BLOCKED, {}, clear=True),
            patch("aws_cli.executor.guard",
                  return_value={"Account": ACCOUNT, "Arn": "arn:aws:iam::325880643273:user/test"}),
            patch.object(ApplicationLoadBalancerHandler, "availability_zones",
                         return_value=["us-east-1a", "us-east-1b"]),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def create(self, kind, config, tags=None):
        plan = route53_executor.plan_for(kind)
        run_id = executor.create(
            self.session, self.root, [item.kind for item in plan], tags or {},
            plan=plan, bundle=config,
        )
        return manifests.load(self.root, run_id)

    def test_global_zone_create_tag_delete_cascades_through_recorded_vpc(self):
        run = self.create("route53-hosted-zone", {"zone_name": "corp.example.test"})
        parent = next(item for item in run["resources"] if item["type"] == "route53-hosted-zone")
        vpc = next(item for item in run["resources"] if item["type"] == "vpc")
        self.assertEqual(parent["dependencies"], [vpc["key"]])
        self.assertEqual(vpc["managed_parent"], parent["key"])
        self.assertEqual(self.session.calls[0][0], "route53")
        self.assertEqual(self.session.calls[0][1]["region_name"], "us-east-1")

        executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "test"})
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(self.session.route53.tags[parent["id"]]["purpose"], "test")
        executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual([item["status"] for item in saved["resources"]], ["DELETED", "DELETED"])
        self.assertLess(self.session.route53.events.index("delete-zone"),
                        self.events.index("delete-vpc"))

    def test_zone_preflight_failure_recovers_and_retries_without_disassociation(self):
        run = self.create("route53-hosted-zone", {"zone_name": "corp.example.test"})
        with patch.object(self.session.route53, "list_resource_record_set_protections",
                          side_effect=ClientError({"Error": {"Code": "AccessDenied"}},
                                                  "ListResourceRecordSetProtections")):
            with self.assertRaises(ClientError):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "route53-hosted-zone")
        self.assertEqual(parent["status"], "DELETE_PENDING")
        self.assertNotIn("route53_delete_operation", parent)
        self.assertNotIn("delete-zone", self.events)
        messages, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertFalse(unresolved)
        self.assertIn("repeat delete", messages[0])
        saved = manifests.load(self.root, run["run_id"])
        executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertTrue(all(item["status"] == "DELETED" for item in saved["resources"]))
        self.assertEqual(self.events.count("delete-zone"), 1)

    def test_zone_unknown_delete_outcome_does_not_retry_or_delete_children(self):
        run = self.create("route53-hosted-zone", {"zone_name": "corp.example.test"})
        with patch.object(self.session.route53, "delete_hosted_zone",
                          side_effect=TimeoutError("unknown outcome")):
            with self.assertRaises(TimeoutError):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "route53-hosted-zone")
        self.assertEqual(parent["route53_delete_operation"], "delete")
        self.assertNotIn("route53_delete_change_id", parent)
        messages, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("outcome unknown", messages[0])
        self.assertNotIn("delete-vpc", self.events)
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][1]["status"],
                         "DELETE_PENDING")

    def test_zone_recovery_waits_for_recorded_delete_change(self):
        run = self.create("route53-hosted-zone", {"zone_name": "corp.example.test"})
        with patch.object(self.session.route53, "get_change", side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        with patch.object(self.session.route53, "get_change",
                          return_value={"ChangeInfo": {"Status": "PENDING"}}):
            messages, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("change still pending", messages[0])
        self.assertNotIn("delete-vpc", self.events)
        messages, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("children require cleanup", messages[0])

    def test_zone_recovery_does_not_assume_unrecorded_deletion(self):
        run = self.create("route53-hosted-zone", {"zone_name": "corp.example.test"})
        with patch.object(self.session.route53, "list_resource_record_set_protections",
                          side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        parent = next(item for item in run["resources"] if item["type"] == "route53-hosted-zone")
        del self.session.route53.zones[parent["id"]]
        messages, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("manual investigation", messages[0])
        self.assertNotIn("delete-vpc", self.events)

    def test_zone_preflight_blocks_records_protections_and_changed_association(self):
        for reason in ("records", "protections", "association"):
            with self.subTest(reason=reason):
                run = self.create("route53-hosted-zone", {"zone_name": "corp.example.test"})
                parent = next(item for item in run["resources"] if item["type"] == "route53-hosted-zone")
                if reason == "association":
                    self.session.route53.zones[parent["id"]]["vpcs"].append(
                        {"VPCId": "vpc-untracked", "VPCRegion": "us-east-1"})
                method = ("list_resource_record_sets" if reason == "records"
                          else "list_resource_record_set_protections")
                response = ({"IsTruncated": False, "ResourceRecordSets": []} if reason == "records"
                            else {"ResourceRecordSetProtections": [{"RecordName": "x"}]})
                with patch.object(self.session.route53, method, return_value=response):
                    with self.assertRaises(ValueError):
                        executor.change(self.session, self.root, run, run["resources"], "delete")
                self.assertIn(parent["id"], self.session.route53.zones)

    def test_health_check_uses_only_supplied_endpoint_and_full_lifecycle(self):
        run = self.create("route53-health-check", {
            "endpoint": "status.example.net", "type": "HTTPS", "port": 443,
        }, {"purpose": "initial"})
        resource = run["resources"][0]
        identity = json.loads(resource["creation_identity"])
        self.assertEqual(identity["config"]["FullyQualifiedDomainName"], "status.example.net.")
        self.assertEqual(identity["config"]["Port"], 443)
        executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "tagged"})
        saved = manifests.load(self.root, run["run_id"])
        executor.change(self.session, self.root, saved, saved["resources"], "delete")
        self.assertEqual(manifests.load(self.root, run["run_id"])["resources"][0]["status"], "DELETED")

    def test_resolver_endpoint_creates_private_network_and_stays_pending_until_absent(self):
        run = self.create("route53-resolver-endpoint", {"source_cidrs": ["10.40.0.0/16"]})
        parent = next(item for item in run["resources"]
                      if item["type"] == "route53-resolver-endpoint")
        children = [item for item in run["resources"] if item.get("managed_parent") == parent["key"]]
        self.assertEqual({item["type"] for item in children},
                         {"vpc", "subnet", route53_executor.SECURITY_GROUP_KIND})
        subnets = [item for item in children if item["type"] == "subnet"]
        self.assertEqual({item["availability_zone"] for item in subnets},
                         {"us-east-1a", "us-east-1b"})
        self.assertEqual({item["cidr_block"] for item in subnets},
                         {"10.0.1.0/24", "10.0.2.0/24"})
        self.assertEqual(self.session.calls[-1][0], "route53resolver")
        self.assertNotIn("region_name", self.session.calls[-1][1])

        executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "validation"})
        saved = manifests.load(self.root, run["run_id"])
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(parent["status"], "ACTIVE")
        self.assertEqual(next(item for item in saved["resources"]
                              if item["type"] == parent["type"])["status"], "DELETE_PENDING")
        self.assertTrue(all(item["status"] == "ACTIVE" for item in saved["resources"]
                            if item.get("managed_parent")))
        del self.session.resolver.endpoints[parent["id"]]
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == parent["type"])
        self.assertEqual(parent["status"], "BUNDLE_CLEANUP_PENDING")
        executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertTrue(all(item["status"] == "DELETED" for item in saved["resources"]))
        self.assertEqual(self.session.resolver.events.count("delete-resolver"), 1)

    def test_resolver_security_group_not_found_recovers_interrupted_cleanup(self):
        run = self.create("route53-resolver-endpoint", {"source_cidrs": ["10.40.0.0/16"]})
        parent = next(item for item in run["resources"] if item["type"] == "route53-resolver-endpoint")
        group = next(item for item in run["resources"] if item["type"] == route53_executor.SECURITY_GROUP_KIND)
        del self.session.resolver.endpoints[parent["id"]]
        del self.network[route53_executor.SECURITY_GROUP_KIND].resources[group["id"]]
        parent.update(status="BUNDLE_CLEANUP_PENDING", delete_verified=True, delete_acknowledged=True)
        group.update(status="DELETE_PENDING", delete_verified=True, delete_acknowledged=True)
        manifests.save(self.root, run)
        handler = ResolverSecurityGroupHandler()
        with patch.object(handler, "_resource", side_effect=ClientError(
                {"Error": {"Code": "InvalidGroup.NotFound"}}, "DescribeSecurityGroups")):
            with patch.dict(registry.HANDLERS, {route53_executor.SECURITY_GROUP_KIND: handler}):
                messages, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertIn("confirmed deleted", " ".join(messages))
        self.assertTrue(unresolved)
        saved = manifests.load(self.root, run["run_id"])
        executor.change(self.session, self.root, saved, saved["resources"], "delete")
        self.assertTrue(all(item["status"] == "DELETED"
                            for item in manifests.load(self.root, run["run_id"])["resources"]))

    def test_resolver_security_group_other_aws_errors_propagate(self):
        handler = ResolverSecurityGroupHandler()
        with patch.object(handler, "_resource", side_effect=ClientError(
                {"Error": {"Code": "UnauthorizedOperation"}}, "DescribeSecurityGroups")):
            with self.assertRaises(ClientError):
                handler.exists(self.session, "sg-1")

    def test_invalid_plan_and_unsafe_resolver_source_fail_before_aws_calls(self):
        with self.assertRaisesRegex(ValueError, "two private subnets"):
            ResolverEndpointHandler.validate_plan_dependencies(["vpc", "subnet"])
        for cidr in ("0.0.0.0/0", "10.0.0.0/7", "2001:db8::/32", "10.1.1.1/24"):
            with self.subTest(cidr=cidr), self.assertRaises(ValueError):
                validate_resolver({"source_cidrs": [cidr]})
        with self.assertRaisesRegex(ValueError, "unique"):
            validate_resolver({"source_cidrs": ["10.0.0.0/16", "10.0.0.0/16"]})
        self.assertEqual(self.session.calls, [])

    def test_mismatched_identity_and_ambiguous_create_are_not_retried(self):
        run = self.create("route53-health-check", {
            "endpoint": "8.8.8.8", "type": "TCP", "port": 443,
        })
        resource = run["resources"][0]
        self.session.route53.health_checks[resource["id"]]["CallerReference"] = "replacement"
        with self.assertRaisesRegex(ValueError, "identity has changed"):
            executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "x"})
        self.assertEqual(self.session.route53.events.count("create-health-check"), 1)
        self.assertEqual(resource["status"], "ACTIVE")

        broken = Route53Client()
        original_create = broken.create_health_check

        def ambiguous_create(**params):
            original_create(**params)
            raise TimeoutError("ambiguous response")

        broken.create_health_check = ambiguous_create
        self.session.route53 = broken
        with self.assertRaises(TimeoutError):
            self.create("route53-health-check", {
                "endpoint": "1.1.1.1", "type": "TCP", "port": 443,
            })
        failed = next(run for run in manifests.inventory(self.root)
                      if run["resources"][0]["status"] == "CREATING")
        self.assertEqual(failed["resources"][0]["status"], "CREATING")
        self.assertEqual(broken.events.count("create-health-check"), 1)

    def test_resolver_security_group_rejects_broad_or_unexpected_rules(self):
        handler = ResolverSecurityGroupHandler()
        client = Mock()
        group_id = "sg-managed"
        client.create_security_group.return_value = {"GroupId": group_id}
        baseline = {
            "GroupId": group_id, "VpcId": "vpc-1", "GroupName": "aws-resource-group",
            "IpPermissions": [],
            "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
        }
        restricted = {
            **baseline,
            "IpPermissions": [
                {**permission, "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": []}
                for permission in reversed(handler.permissions(["10.40.0.0/16"]))
            ],
            "IpPermissionsEgress": [],
        }
        client.describe_security_groups.side_effect = [
            {"SecurityGroups": [baseline]}, {"SecurityGroups": [restricted]},
            {"SecurityGroups": [restricted]},
        ]
        handler.client = lambda _session: client
        receipt = handler.create_for_resolver(
            Mock(), "aws-resource-group", {}, {"vpc-key": type(
                "VPC", (), {"resource_id": "vpc-1"})()}, ["10.40.0.0/16"])
        handler.initialize(Mock(), receipt.resource_id, receipt.identity, {})
        self.assertEqual(client.authorize_security_group_ingress.call_args.kwargs["IpPermissions"],
                         handler.permissions(["10.40.0.0/16"]))
        self.assertEqual(client.revoke_security_group_egress.call_count, 1)
        self.assertTrue(handler.matches_identity(Mock(), group_id, receipt.identity))

    def test_resolver_security_group_recovery_accepts_aws_rule_shape(self):
        handler = ResolverSecurityGroupHandler()
        client = Mock()
        handler.client = lambda _session: client
        group_id = "sg-managed"
        cidrs = ["10.40.0.0/16", "10.41.0.0/16"]
        identity = json.dumps({"id": group_id, "vpc_id": "vpc-1",
                               "name": "aws-resource-group", "source_cidrs": cidrs})
        rules = [
            {**rule, "IpRanges": list(reversed(rule["IpRanges"])),
             "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": []}
            for rule in reversed(handler.permissions(cidrs))
        ]
        group = {"GroupId": group_id, "VpcId": "vpc-1", "GroupName": "aws-resource-group",
                 "IpPermissions": rules, "IpPermissionsEgress": []}
        client.describe_security_groups.return_value = {"SecurityGroups": [group]}
        handler.initialize(Mock(), group_id, identity, {})
        self.assertTrue(handler.matches_identity(Mock(), group_id, identity))
        client.authorize_security_group_ingress.assert_not_called()
        client.revoke_security_group_egress.assert_not_called()

        for field, value in (("UserIdGroupPairs", [{"GroupId": "sg-other"}]),
                             ("Ipv6Ranges", [{"CidrIpv6": "::/0"}]),
                             ("PrefixListIds", [{"PrefixListId": "pl-other"}]),
                             ("IpRanges", [{"CidrIp": "0.0.0.0/0"}]),
                             ("FromPort", 22)):
            with self.subTest(field=field):
                group["IpPermissions"] = [{**rules[0], field: value}, rules[1]]
                self.assertFalse(handler.matches_identity(Mock(), group_id, identity))
                with self.assertRaisesRegex(ValueError, "Unexpected Resolver security-group ingress"):
                    handler.initialize(Mock(), group_id, identity, {})
        group["IpPermissions"] = rules
        group["IpPermissionsEgress"] = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        self.assertFalse(handler.matches_identity(Mock(), group_id, identity))


if __name__ == "__main__":
    unittest.main()
