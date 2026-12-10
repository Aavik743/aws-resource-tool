"""Mocked lifecycle tests for regional API Gateway and Application Load Balancer."""

import io
import json
import tempfile
import unittest
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import ANY, Stubber

from aws_cli import executor, manifests, registry
from aws_cli.cli import main
from aws_cli.handlers.apigw_rest import RestApiHandler
from aws_cli.handlers.elb_classic import ClassicLoadBalancerHandler
from aws_cli.handlers.elb_v2 import ApplicationLoadBalancerHandler, NetworkLoadBalancerHandler
from aws_cli.handlers.elb_v2_target_group import TargetGroupHandler
from aws_cli.models import CreatedResource, Dependency


class RestApiHandlerTests(unittest.TestCase):
    def setUp(self):
        session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test",
                                region_name="us-east-1")
        self.client = RestApiHandler.client(session)
        self.handler = RestApiHandler()
        self.session = session
        self.stubber = Stubber(self.client)
        self.stubber.activate()
        self.addCleanup(self.stubber.deactivate)
        client_patch = patch.object(self.handler, "client", return_value=self.client)
        client_patch.start()
        self.addCleanup(client_patch.stop)
        self.tags = {"team": "omnitrix", "managed-by": "aws-resource-tool",
                     "created-by": "tester", "run-id": "run"}
        self.name = "aws-resource-test"
        self.resource_id = "abc123"
        self.created = datetime(2026, 12, 9, tzinfo=timezone.utc)
        self.arn = f"arn:aws:apigateway:us-east-1::/restapis/{self.resource_id}"
        self.api = {
            "id": self.resource_id,
            "name": self.name,
            "createdDate": self.created,
            "endpointConfiguration": {"types": ["REGIONAL"]},
            "disableExecuteApiEndpoint": True,
        }

    def describe_api(self, response=None):
        self.stubber.add_response("get_rest_api", response or self.api,
                                  {"restApiId": self.resource_id})

    def test_create_tag_readback_and_delete(self):
        self.stubber.add_response("create_rest_api", self.api, {
            "name": self.name,
            "description": "Managed by aws-resource-tool; regional REST API without deployments",
            "endpointConfiguration": {"types": ["REGIONAL"]},
            "disableExecuteApiEndpoint": True,
            "tags": self.tags,
        })
        created = self.handler.create(self.session, self.name, self.tags, {})
        self.assertEqual(created.resource_id, self.resource_id)
        self.describe_api()
        self.assertTrue(self.handler.matches_identity(self.session, created.resource_id, created.identity))
        self.stubber.add_response("get_tags", {"tags": self.tags}, {"resourceArn": self.arn})
        self.assertEqual(self.handler.read_tags(self.session, self.resource_id), self.tags)

        updated = {**self.tags, "purpose": "validation"}
        self.stubber.add_response("untag_resource", {}, {
            "resourceArn": self.arn, "tagKeys": ["obsolete"],
        })
        self.stubber.add_response("tag_resource", {}, {
            "resourceArn": self.arn, "tags": {"purpose": "validation"},
        })
        self.handler.update_tags(self.session, self.resource_id,
                                 {"obsolete": None, "purpose": "validation"})
        self.stubber.add_response("get_tags", {"tags": updated}, {"resourceArn": self.arn})
        self.assertEqual(self.handler.read_tags(self.session, self.resource_id), updated)

        self.stubber.add_response("delete_rest_api", {}, {"restApiId": self.resource_id})
        self.handler.delete(self.session, self.resource_id)
        self.stubber.add_client_error("get_rest_api", service_error_code="NotFoundException",
                                      expected_params={"restApiId": self.resource_id})
        self.assertFalse(self.handler.exists(self.session, self.resource_id))
        self.stubber.assert_no_pending_responses()
        self.assertEqual(self.client.meta.config.retries["total_max_attempts"], 1)

    def test_identity_mismatch_and_unknown_delete_observation_fail_closed(self):
        changed = dict(self.api, name="replacement")
        self.describe_api(changed)
        self.assertFalse(self.handler.matches_identity(self.session, self.resource_id,
                                                       json.dumps({
                                                           "id": self.resource_id, "name": self.name,
                                                           "createdDate": self.created.isoformat(),
                                                           "endpointTypes": ["REGIONAL"],
                                                           "disableExecuteApiEndpoint": True,
                                                       })))
        self.stubber.add_client_error("get_rest_api", service_error_code="AccessDeniedException",
                                      expected_params={"restApiId": self.resource_id})
        with self.assertRaises(ClientError):
            self.handler.exists(self.session, self.resource_id)
        self.stubber.assert_no_pending_responses()

    def test_ambiguous_create_is_not_retried(self):
        params = {
            "name": self.name,
            "description": "Managed by aws-resource-tool; regional REST API without deployments",
            "endpointConfiguration": {"types": ["REGIONAL"]},
            "disableExecuteApiEndpoint": True,
            "tags": self.tags,
        }
        self.stubber.add_client_error("create_rest_api", service_error_code="InternalFailure",
                                      http_status_code=500, expected_params=params)
        with self.assertRaises(ClientError):
            self.handler.create(self.session, self.name, self.tags, {})
        self.stubber.assert_no_pending_responses()
        self.assertEqual(self.client.meta.config.retries["total_max_attempts"], 1)


class ApplicationLoadBalancerHandlerTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock(region_name="us-east-1")
        self.client = Mock()
        self.session.client.return_value = self.client
        self.handler = ApplicationLoadBalancerHandler()
        self.tags = {"team": "omnitrix", "managed-by": "aws-resource-tool",
                     "created-by": "tester", "run-id": "run"}
        self.dependencies = {
            "v": Dependency("vpc", "vpc-1"),
            "s1": Dependency("subnet", "subnet-1"),
            "s2": Dependency("subnet", "subnet-2"),
            "g": Dependency("security-group", "sg-1"),
        }
        self.created = datetime(2026, 12, 9, tzinfo=timezone.utc)
        self.arn = "arn:aws:elasticloadbalancing:us-east-1:325880643273:loadbalancer/app/test/1234"
        self.listener_arn = "arn:aws:elasticloadbalancing:us-east-1:325880643273:listener/app/test/1234/5678"
        self.rule_arn = "arn:aws:elasticloadbalancing:us-east-1:325880643273:listener-rule/app/test/1234/5678/9012"
        self.load_balancer = {
            "LoadBalancerArn": self.arn, "LoadBalancerName": "ar" + "a" * 30,
            "CreatedTime": self.created, "DNSName": "internal-test.example",
            "CanonicalHostedZoneId": "Z123", "VpcId": "vpc-1",
            "AvailabilityZones": [{"SubnetId": "subnet-1"}, {"SubnetId": "subnet-2"}],
            "SecurityGroups": ["sg-1"], "Scheme": "internal", "Type": "application",
            "IpAddressType": "ipv4", "State": {"Code": "active"},
        }
        self.listener = {
            "ListenerArn": self.listener_arn, "LoadBalancerArn": self.arn,
            "Protocol": "HTTP", "Port": 8080,
            "DefaultActions": [{
                "Type": "fixed-response", "Order": 1,
                "FixedResponseConfig": {
                    "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "Not found",
                },
            }],
        }
        self.tag_values = {**self.tags, "Name": self.load_balancer["LoadBalancerName"]}
        self.tag_map = dict(self.tag_values)
        self.client.create_load_balancer.side_effect = self.create_load_balancer
        self.client.describe_load_balancers.return_value = {"LoadBalancers": [self.load_balancer]}
        self.listener_created = False
        self.client.describe_listeners.side_effect = lambda **kwargs: {
            "Listeners": [self.listener] if self.listener_created else []
        }
        self.client.describe_tags.side_effect = self.describe_tags
        self.client.create_listener.side_effect = self.create_listener
        self.rule = {"RuleArn": self.rule_arn, "Priority": "default", "IsDefault": True,
                     "Actions": self.listener["DefaultActions"]}
        self.client.describe_rules.return_value = {"Rules": [self.rule]}

    def describe_tags(self, ResourceArns):
        return {"TagDescriptions": [
            {"ResourceArn": arn, "Tags": [
                {"Key": key, "Value": value} for key, value in sorted(self.tag_map.items())
            ]}
            for arn in ResourceArns
        ]}

    def create_load_balancer(self, **kwargs):
        self.load_balancer["LoadBalancerName"] = kwargs["Name"]
        self.tag_values = {**self.tags, "Name": kwargs["Name"]}
        self.tag_map = dict(self.tag_values)
        return {"LoadBalancers": [self.load_balancer]}

    def create_listener(self, **kwargs):
        self.listener_created = True
        return {"Listeners": [{"ListenerArn": self.listener_arn}]}

    @staticmethod
    def tags_for(params):
        return {item["Key"]: item["Value"] for item in params["Tags"]}

    def test_internal_application_listener_tags_and_async_delete(self):
        receipt = self.handler.create(self.session, "planned-name", self.tags, self.dependencies)
        self.assertEqual(receipt.resource_id, self.arn)
        self.assertEqual(self.session.client.call_args.kwargs["config"].retries["total_max_attempts"], 1)
        params = self.client.create_load_balancer.call_args.kwargs
        self.assertEqual(params["Type"], "application")
        self.assertEqual(params["Scheme"], "internal")
        self.assertEqual(params["IpAddressType"], "ipv4")
        self.assertEqual(set(params["Subnets"]), {"subnet-1", "subnet-2"})
        self.assertEqual(params["SecurityGroups"], ["sg-1"])
        self.assertEqual(self.tags_for(params), self.tag_values)

        checkpoints = []
        self.handler.initialize_bundle(
            self.session, self.arn, receipt.identity, 8080, self.tags,
            lambda status, identity: checkpoints.append((status, identity)),
        )
        identity = checkpoints[-1][1]
        self.assertEqual([status for status, _ in checkpoints],
                         ["LISTENER_PENDING", "LISTENER_ACKNOWLEDGED", "LISTENER_ACKNOWLEDGED"])
        self.assertTrue(self.handler.matches_identity(self.session, self.arn, identity))
        listener_params = self.client.create_listener.call_args.kwargs
        self.assertEqual(listener_params["Protocol"], "HTTP")
        self.assertEqual(listener_params["Port"], 8080)
        self.assertEqual(listener_params["DefaultActions"][0]["Type"], "fixed-response")
        self.assertEqual(listener_params["Tags"], [
            {"Key": key, "Value": value} for key, value in sorted(self.tag_values.items())
        ])
        self.assertEqual(self.handler.read_tags(self.session, self.arn), self.tag_values)

        updated = {**self.tag_values, "purpose": "validation"}
        self.client.add_tags.side_effect = lambda ResourceArns, Tags: self.tag_map.update(
            {item["Key"]: item["Value"] for item in Tags}
        )
        self.client.remove_tags.side_effect = lambda ResourceArns, TagKeys: [
            self.tag_map.pop(key, None) for key in TagKeys
        ]
        self.handler.update_tags(self.session, self.arn, {"purpose": "validation"})
        self.assertEqual(self.client.add_tags.call_count, 2)
        self.assertEqual([call.kwargs["ResourceArns"] for call in self.client.add_tags.call_args_list],
                         [[self.arn], [self.listener_arn]])
        self.assertEqual(self.handler.read_tags(self.session, self.arn), updated)

        self.handler.delete(self.session, self.arn)
        self.assertEqual(self.client.delete_load_balancer.call_args.kwargs,
                         {"LoadBalancerArn": self.arn})
        self.assertTrue(self.handler.exists(self.session, self.arn))
        self.client.describe_load_balancers.side_effect = ClientError(
            {"Error": {"Code": "LoadBalancerNotFound", "Message": "deleted"}}, "DescribeLoadBalancers"
        )
        self.assertFalse(self.handler.exists(self.session, self.arn))

    def test_missing_or_changed_listener_and_access_errors_do_not_confirm_ownership(self):
        receipt = self.handler.create(self.session, "planned-name", self.tags, self.dependencies)
        expected = json.loads(receipt.identity)
        expected.update(ListenerArn=self.listener_arn, ListenerProtocol="HTTP", ListenerPort=8080)
        self.client.describe_listeners.side_effect = None
        self.client.describe_listeners.return_value = {"Listeners": [dict(self.listener, Port=8081)]}
        self.assertFalse(self.handler.matches_identity(self.session, self.arn, json.dumps(expected)))
        self.client.describe_load_balancers.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "denied"}}, "DescribeLoadBalancers"
        )
        with self.assertRaises(ClientError):
            self.handler.exists(self.session, self.arn)

    def test_ambiguous_creation_is_single_attempt_and_divergent_tags_are_not_shared(self):
        self.client.create_load_balancer.side_effect = EndpointConnectionError(
            endpoint_url="https://elasticloadbalancing.us-east-1.amazonaws.com"
        )
        with self.assertRaises(EndpointConnectionError):
            self.handler.create(self.session, "planned-name", self.tags, self.dependencies)
        self.client.create_load_balancer.assert_called_once()

        self.client.create_load_balancer.side_effect = None
        self.client.create_load_balancer.return_value = {"LoadBalancers": [self.load_balancer]}
        self.client.describe_listeners.side_effect = None
        self.client.describe_listeners.return_value = {"Listeners": [self.listener]}
        self.client.describe_tags.side_effect = None
        self.client.describe_tags.return_value = {"TagDescriptions": [
            {"ResourceArn": self.arn, "Tags": [{"Key": "team", "Value": "wrong"}]},
            {"ResourceArn": self.listener_arn, "Tags": [
                {"Key": key, "Value": value} for key, value in self.tags.items()
            ]},
        ]}
        self.assertNotIn("team", self.handler.read_tags(self.session, self.arn))

    def test_extra_tags_and_one_sided_tag_changes(self):
        self.listener_created = True
        identity = json.dumps({"ListenerArn": self.listener_arn})
        lb_tags = {**self.tag_values, "Owner": "external"}
        listener_tags = dict(self.tag_values)
        self.client.describe_tags.side_effect = lambda ResourceArns: {"TagDescriptions": [
            {"ResourceArn": arn, "Tags": [
                {"Key": key, "Value": value} for key, value in
                (lb_tags if arn == self.arn else listener_tags).items()
            ]} for arn in ResourceArns
        ]}
        self.assertEqual(self.handler.read_tags(self.session, self.arn), self.tag_values)
        self.assertFalse(self.handler.tag_changes_match(self.session, self.arn, identity, {"Owner": None}))
        self.assertFalse(self.handler.tag_changes_match(self.session, self.arn, identity, {"Owner": "external"}))
        listener_tags["Owner"] = "external"
        self.assertTrue(self.handler.tag_changes_match(self.session, self.arn, identity, {"Owner": "external"}))
        lb_tags.pop("Owner")
        listener_tags.pop("Owner")
        self.assertTrue(self.handler.tag_changes_match(self.session, self.arn, identity, {"Owner": None}))
        self.listener_created = False
        self.assertFalse(self.handler.tag_changes_match(self.session, self.arn, identity, {"Owner": None}))

    def test_partial_tag_update_does_not_retry_or_continue_after_failure(self):
        self.listener_created = True
        self.client.add_tags.side_effect = [
            {}, ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "AddTags")
        ]
        with self.assertRaises(ClientError):
            self.handler.update_tags(self.session, self.arn, {"purpose": "validation"})
        self.assertEqual([call.kwargs["ResourceArns"] for call in self.client.add_tags.call_args_list],
                         [[self.arn], [self.listener_arn]])
        self.client.remove_tags.assert_not_called()

    def test_tag_removals_address_each_resource_separately(self):
        self.listener_created = True
        self.handler.update_tags(self.session, self.arn, {"purpose": None})
        self.assertEqual([call.kwargs["ResourceArns"] for call in self.client.remove_tags.call_args_list],
                         [[self.arn], [self.listener_arn]])

    def test_untracked_routing_is_not_accepted(self):
        receipt = self.handler.create(self.session, "planned-name", self.tags, self.dependencies)
        checkpoints = []
        arguments = (self.session, self.arn, receipt.identity, 8080, self.tags,
                     lambda status, identity: checkpoints.append((status, identity)))
        if self.handler.lb_type == "application":
            self.handler.initialize_bundle(*arguments)
            self.client.describe_rules.return_value = {"Rules": [self.rule, {"IsDefault": False}]}
        else:
            self.handler.initialize_bundle(*arguments, "tg-arn")
            self.listener["DefaultActions"][0]["ForwardConfig"] = {
                "TargetGroups": [{"TargetGroupArn": "tg-arn"}, {"TargetGroupArn": "other"}]
            }
        self.assertFalse(self.handler.matches_identity(self.session, self.arn, checkpoints[-1][1]))

    def test_create_and_listener_requests_match_installed_boto3_model(self):
        session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test",
                                region_name="us-east-1")
        client = self.handler.client(session)
        stubber = Stubber(client)
        created_lb = dict(self.load_balancer, State={"Code": "provisioning"})
        listener = dict(self.listener)
        stubber.add_response("create_load_balancer", {"LoadBalancers": [created_lb]}, {
            "Name": ANY,
            "Type": self.handler.lb_type,
            "Scheme": "internal",
            "IpAddressType": "ipv4",
            "Subnets": ["subnet-1", "subnet-2"],
            "SecurityGroups": ["sg-1"],
            "Tags": ANY,
        })
        stubber.add_response("describe_load_balancers", {"LoadBalancers": [created_lb]},
                             {"LoadBalancerArns": [self.arn]})
        stubber.add_response("describe_listeners", {"Listeners": []},
                             {"LoadBalancerArn": self.arn})
        stubber.add_response("create_listener", {"Listeners": [listener]}, {
            "LoadBalancerArn": self.arn,
            "Protocol": self.listener["Protocol"],
            "Port": 8080,
            "DefaultActions": ([{
                "Type": "fixed-response",
                "FixedResponseConfig": {
                    "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "Not found",
                },
            }] if self.handler.lb_type == "application" else [
                {"Type": "forward", "TargetGroupArn": "tg-arn"}
            ]),
            "Tags": ANY,
        })
        if self.handler.lb_type == "application":
            stubber.add_response("describe_rules", {"Rules": [self.rule]},
                                 {"ListenerArn": self.listener_arn})
        stubber.add_response("describe_load_balancers", {"LoadBalancers": [created_lb]},
                             {"LoadBalancerArns": [self.arn]})
        stubber.add_response("describe_listeners", {"Listeners": [listener]},
                             {"LoadBalancerArn": self.arn})
        if self.handler.lb_type == "application":
            stubber.add_response("describe_rules", {"Rules": [self.rule]},
                                 {"ListenerArn": self.listener_arn})
        stubber.activate()
        self.addCleanup(stubber.deactivate)
        fixed_uuid = Mock(hex="a" * 32)
        with patch.object(self.handler, "client", return_value=client), \
                patch("aws_cli.handlers.elb_v2.uuid.uuid4", return_value=fixed_uuid):
            receipt = self.handler.create(session, "planned-name", self.tags, self.dependencies)
            arguments = (session, self.arn, receipt.identity, 8080, self.tags, lambda *args: None)
            if self.handler.lb_type == "network":
                self.handler.initialize_bundle(*arguments, "tg-arn")
            else:
                self.handler.initialize_bundle(*arguments)
        stubber.assert_no_pending_responses()


class NetworkLoadBalancerHandlerTests(ApplicationLoadBalancerHandlerTests):
    def setUp(self):
        super().setUp()
        self.handler = NetworkLoadBalancerHandler()
        self.load_balancer["Type"] = "network"
        self.dependencies["tg"] = Dependency("elb-v2-target-group", "tg-arn")
        self.listener.update(Protocol="TCP", DefaultActions=[{"Type": "forward", "TargetGroupArn": "tg-arn"}])

    def test_internal_application_listener_tags_and_async_delete(self):
        receipt = self.handler.create(self.session, "planned-name", self.tags, self.dependencies)
        self.assertEqual(self.client.create_load_balancer.call_args.kwargs["Type"], "network")
        checkpoints = []
        self.handler.initialize_bundle(
            self.session, self.arn, receipt.identity, 8080, self.tags,
            lambda status, identity: checkpoints.append((status, identity)), "tg-arn",
        )
        self.assertEqual(self.client.create_listener.call_args.kwargs["DefaultActions"],
                         [{"Type": "forward", "TargetGroupArn": "tg-arn"}])
        self.assertTrue(self.handler.matches_identity(self.session, self.arn, checkpoints[-1][1]))
        self.listener["DefaultActions"] = [{"Type": "forward", "TargetGroupArn": "other"}]
        self.assertFalse(self.handler.matches_identity(self.session, self.arn, checkpoints[-1][1]))

class TargetGroupHandlerTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock(region_name="us-east-1")
        self.client = Mock()
        self.session.client.return_value = self.client
        self.handler = TargetGroupHandler()
        self.tags = {"team": "omnitrix", "run-id": "run"}
        self.group = {"TargetGroupArn": "tg-arn", "TargetGroupName": "group",
                      "Protocol": "TCP", "Port": 8080, "VpcId": "vpc-1",
                      "TargetType": "instance", "LoadBalancerArns": []}
        def create_target_group(**kwargs):
            self.group["TargetGroupName"] = kwargs["Name"]
            return {"TargetGroups": [self.group]}
        self.client.create_target_group.side_effect = create_target_group
        self.client.describe_target_groups.return_value = {"TargetGroups": [self.group]}
        self.client.describe_target_health.return_value = {"TargetHealthDescriptions": []}

    def test_create_identity_tags_and_empty_deletion(self):
        receipt = self.handler.create_for_listener(
            self.session, "ignored", self.tags, {"v": Dependency("vpc", "vpc-1")}, 8080
        )
        self.assertTrue(self.handler.matches_identity(self.session, receipt.resource_id, receipt.identity))
        params = self.client.create_target_group.call_args.kwargs
        self.assertEqual((params["Protocol"], params["Port"], params["TargetType"]), ("TCP", 8080, "instance"))
        self.client.describe_tags.return_value = {"TagDescriptions": [
            {"ResourceArn": "tg-arn", "Tags": [{"Key": "team", "Value": "omnitrix"}]}
        ]}
        self.assertEqual(self.handler.read_tags(self.session, "tg-arn"), {"team": "omnitrix"})
        self.handler.update_tags(self.session, "tg-arn", {"purpose": "test", "old": None})
        self.client.add_tags.assert_called_once()
        self.client.remove_tags.assert_called_once()
        self.handler.delete(self.session, "tg-arn")
        self.client.delete_target_group.assert_called_once_with(TargetGroupArn="tg-arn")

    def test_registered_targets_or_associations_block_deletion(self):
        self.client.describe_target_health.return_value = {"TargetHealthDescriptions": [{"Target": {"Id": "i-1"}}]}
        with self.assertRaisesRegex(ValueError, "confirmed empty"):
            self.handler.delete(self.session, "tg-arn")
        self.group["LoadBalancerArns"] = ["other-lb"]
        with self.assertRaisesRegex(ValueError, "associations"):
            self.handler.delete(self.session, "tg-arn")
        self.client.delete_target_group.assert_not_called()

    def test_ambiguous_creation_is_not_retried_and_targets_invalidate_identity(self):
        self.client.create_target_group.side_effect = EndpointConnectionError(endpoint_url="https://example.test")
        with self.assertRaises(EndpointConnectionError):
            self.handler.create_for_listener(
                self.session, "ignored", self.tags, {"v": Dependency("vpc", "vpc-1")}, 8080
            )
        self.client.create_target_group.assert_called_once()
        identity = self.handler._identity(self.group)
        self.client.describe_target_health.return_value = {"TargetHealthDescriptions": [{"Target": {"Id": "i-1"}}]}
        self.assertFalse(self.handler.matches_identity(self.session, "tg-arn", identity))

    def test_create_request_matches_installed_boto3_model(self):
        session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test",
                                region_name="us-east-1")
        client = self.handler.client(session)
        name = "tg" + "a" * 30
        group = dict(self.group, TargetGroupName=name,
                     TargetGroupArn="arn:aws:elasticloadbalancing:us-east-1:325880643273:targetgroup/test/1234")
        stubber = Stubber(client)
        stubber.add_response("create_target_group", {"TargetGroups": [group]}, {
            "Name": name, "Protocol": "TCP", "Port": 8080, "VpcId": "vpc-1",
            "TargetType": "instance", "Tags": ANY,
        })
        stubber.activate()
        self.addCleanup(stubber.deactivate)
        with patch.object(self.handler, "client", return_value=client), \
                patch("aws_cli.handlers.elb_v2_target_group.uuid.uuid4", return_value=Mock(hex="a" * 32)):
            receipt = self.handler.create_for_listener(
                session, "ignored", self.tags, {"v": Dependency("vpc", "vpc-1")}, 8080
            )
        self.assertEqual(receipt.resource_id, group["TargetGroupArn"])
        self.assertTrue(receipt.identity)
        stubber.assert_no_pending_responses()


class _NetworkHandler:
    def __init__(self, kind, events):
        self.kind = kind
        self.events = events
        self.resources = {}

    def validate_plan_dependencies(self, kinds):
        return None

    def create(self, session, name, tags, dependencies):
        resource_id = f"{self.kind}-{len(self.resources) + 1}"
        self.resources[resource_id] = dict(tags)
        return CreatedResource(resource_id, resource_id)

    def create_in_zone(self, session, name, tags, dependencies, zone, cidr_block):
        resource = self.create(session, name, tags, dependencies)
        self.zones = getattr(self, "zones", []) + [(zone, cidr_block)]
        return resource

    def verify_zone(self, session, resource_id, zone):
        return None

    def matches_identity(self, session, resource_id, identity):
        return identity == resource_id and resource_id in self.resources

    def exists(self, session, resource_id):
        return resource_id in self.resources

    def read_tags(self, session, resource_id):
        return dict(self.resources[resource_id])

    def update_tags(self, session, resource_id, changes):
        for key, value in changes.items():
            if value is None:
                self.resources[resource_id].pop(key, None)
            else:
                self.resources[resource_id][key] = value

    def delete(self, session, resource_id):
        self.events.append(self.kind)
        del self.resources[resource_id]


class LoadBalancerBundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.session = Mock(region_name="us-east-1")
        self.events = []
        self.networks = {kind: _NetworkHandler(kind, self.events)
                         for kind in ("vpc", "subnet", "security-group")}
        self.handler = ApplicationLoadBalancerHandler()
        self.parent_tags = {}
        self.parent_exists = True
        self.clock = 0
        self.parent = registry.HANDLERS["elb-v2"]
        handlers = {**registry.HANDLERS, **self.networks, "elb-v2": self.handler}
        self.patches = [
            patch.dict(registry.BLOCKED, {key: value for key, value in registry.BLOCKED.items()
                                         if key != "elb-v2"}, clear=True),
            patch.dict(registry.HANDLERS, handlers, clear=True),
            patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}),
            patch("aws_cli.executor.monotonic", side_effect=lambda: self.clock),
            patch("aws_cli.executor.sleep", side_effect=self.advance_clock),
            patch.object(ApplicationLoadBalancerHandler, "availability_zones",
                         return_value=["us-east-1a", "us-east-1b"]),
            patch.object(self.handler, "create", side_effect=self.create_parent),
            patch.object(self.handler, "initialize_bundle", side_effect=self.initialize_parent),
            patch.object(self.handler, "matches_identity", return_value=True),
            patch.object(self.handler, "matches_deletion_identity", return_value=True),
            patch.object(self.handler, "exists", side_effect=lambda *args: self.parent_exists),
            patch.object(self.handler, "state", return_value="active"),
            patch.object(self.handler, "read_tags", side_effect=lambda *args: dict(self.parent_tags)),
            patch.object(self.handler, "tag_changes_match", return_value=True),
            patch.object(self.handler, "update_tags", side_effect=self.update_parent_tags),
            patch.object(self.handler, "delete", side_effect=lambda *args: self.events.append("elb-v2")),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def advance_clock(self, seconds):
        self.clock += seconds

    def create_parent(self, session, name, tags, dependencies):
        self.parent_tags.update(tags)
        return CreatedResource("alb-arn", "alb-identity")

    def initialize_parent(self, session, resource_id, identity, listener_port, tags, checkpoint):
        checkpoint("LISTENER_PENDING", identity)
        checkpoint("LISTENER_ACKNOWLEDGED", identity)

    def update_parent_tags(self, session, resource_id, changes):
        for key, value in changes.items():
            if value is None:
                self.parent_tags.pop(key, None)
            else:
                self.parent_tags[key] = value

    def create_run(self, *, listener_port=8080):
        plan = executor.load_balancer_plan(1)
        run_id = executor.create(
            self.session, self.root, [item.kind for item in plan], {},
            plan=plan, bundle={"listener_port": listener_port, "lb_type": "application",
                               "accept_best_effort": True},
        )
        return manifests.load(self.root, run_id)

    def test_bundle_tag_pending_delete_and_recorded_reverse_cleanup(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        children = [item for item in run["resources"] if item.get("managed_parent") == parent["key"]]
        self.assertEqual({item["type"] for item in children},
                         {"vpc", "subnet", "security-group"})
        subnets = [item for item in children if item["type"] == "subnet"]
        self.assertEqual({item["cidr_block"] for item in subnets}, {"10.0.1.0/24", "10.0.2.0/24"})
        self.assertEqual({item["availability_zone"] for item in subnets},
                         {"us-east-1a", "us-east-1b"})
        self.assertEqual(len(parent["dependencies"]), 4)

        executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "test"})
        self.assertEqual(self.parent_tags["purpose"], "test")
        self.assertTrue(all(resource["purpose"] == "test"
                            for handler in self.networks.values()
                            for resource in handler.resources.values()))

        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, manifests.load(self.root, run["run_id"]),
                            manifests.load(self.root, run["run_id"])["resources"], "delete")
        self.assertEqual(self.events, ["elb-v2"])
        result, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("deletion still pending", result[0])

        self.parent_exists = False
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "elb-v2")
        self.assertEqual(parent["status"], "BUNDLE_CLEANUP_PENDING")
        executor.change(self.session, self.root, saved, saved["resources"], "delete")
        self.assertEqual(self.events[0], "elb-v2")
        self.assertEqual(self.events[-1], "vpc")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-v2")["status"],
                         "DELETION_ASSUMED")
        self.assertTrue(all(item["status"] == "DELETED" for item in saved["resources"]
                            if item["type"] != "elb-v2"))

    def test_single_alb_delete_waits_and_retries_rejected_security_group(self):
        run = self.create_run()
        group = self.networks["security-group"]
        original_delete = group.delete
        original_exists = group.exists
        rejection = ClientError({
            "Error": {"Code": "DependencyViolation", "Message": "group is in use"},
            "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-123"},
        }, "DeleteSecurityGroup")
        attempts = []

        def delete_group(*args):
            attempts.append(args)
            if len(attempts) == 1:
                raise rejection
            return original_delete(*args)

        def advance(seconds):
            self.advance_clock(seconds)
            self.parent_exists = False

        def group_exists(session, resource_id):
            return original_exists(session, resource_id) or (
                "security-group" in self.events and self.clock < 30)

        output = io.StringIO()
        with patch.object(group, "delete", side_effect=delete_group), \
                patch.object(group, "exists", side_effect=group_exists), \
                patch("aws_cli.executor.sleep", side_effect=advance), \
                patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                patch("sys.stdout", output):
            self.assertEqual(main(["delete", "--run", run["run_id"], "--yes"]), 0)
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(self.events, ["elb-v2", "security-group", "subnet", "subnet", "vpc"])
        self.assertEqual(len(attempts), 2)
        self.assertEqual(self.clock, 30)
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-v2")["status"],
                         "DELETION_ASSUMED")
        self.assertTrue(all(item["status"] == "DELETED" for item in saved["resources"]
                            if item.get("managed_parent")))
        self.assertIn("may wait up to five minutes", output.getvalue())

    def test_alb_security_group_timeout_leaves_rejected_cleanup_pending(self):
        run = self.create_run()
        group = self.networks["security-group"]
        self.handler.delete.side_effect = lambda *args: (
            self.events.append("elb-v2"), setattr(self, "parent_exists", False))
        rejection = ClientError({
            "Error": {"Code": "DependencyViolation", "Message": "group is in use"},
            "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-123"},
        }, "DeleteSecurityGroup")
        with patch.object(group, "delete", side_effect=rejection):
            with self.assertRaisesRegex(ValueError, "cleanup wait timed out"):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        group_record = next(item for item in saved["resources"] if item["type"] == "security-group")
        self.assertEqual(self.clock, 300)
        self.assertEqual(group_record["status"], "ACTIVE")
        self.assertEqual(group_record["delete_rejection"]["code"], "DependencyViolation")
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-v2")["status"],
                         "BUNDLE_CLEANUP_PENDING")
        self.assertEqual(self.events, ["elb-v2"])

    def test_alb_rejected_cleanup_rechecks_ownership_before_retry(self):
        run = self.create_run()
        group = self.networks["security-group"]
        self.handler.delete.side_effect = lambda *args: (
            self.events.append("elb-v2"), setattr(self, "parent_exists", False))
        rejection = ClientError({
            "Error": {"Code": "DependencyViolation", "Message": "group is in use"},
            "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-123"},
        }, "DeleteSecurityGroup")

        def change_owner(seconds):
            self.advance_clock(seconds)
            for tags in group.resources.values():
                tags["run-id"] = "other"

        with patch.object(group, "delete", side_effect=rejection) as delete, \
                patch("aws_cli.executor.sleep", side_effect=change_owner):
            with self.assertRaisesRegex(ValueError, "ownership"):
                executor.change(self.session, self.root, run, run["resources"], "delete")
            delete.assert_called_once()
        self.assertEqual(self.events, ["elb-v2"])

    def test_alb_unknown_security_group_delete_is_not_retried(self):
        run = self.create_run()
        group = self.networks["security-group"]
        self.handler.delete.side_effect = lambda *args: (
            self.events.append("elb-v2"), setattr(self, "parent_exists", False))
        with patch.object(group, "delete", side_effect=EndpointConnectionError(
                endpoint_url="https://ec2.us-east-1.amazonaws.com")) as delete:
            with self.assertRaises(EndpointConnectionError):
                executor.change(self.session, self.root, run, run["resources"], "delete")
            delete.assert_called_once()
        saved = manifests.load(self.root, run["run_id"])
        group_record = next(item for item in saved["resources"] if item["type"] == "security-group")
        self.assertEqual(group_record["status"], "DELETE_PENDING")
        self.assertNotIn("delete_rejection", group_record)
        self.assertEqual(self.events, ["elb-v2"])

    def test_partial_listener_tag_removal_stays_pending_during_recovery(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        self.parent_tags["Owner"] = "external"
        self.handler.tag_changes_match.return_value = False
        with self.assertRaisesRegex(ValueError, "listener tag readback"):
            executor.change(self.session, self.root, run, run["resources"], "tag", {"Owner": None})
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "elb-v2")
        self.assertEqual(parent["status"], "TAG_PENDING")
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertTrue(any("tag changes not verified" in result for result in results))
        self.handler.tag_changes_match.return_value = True
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertFalse(unresolved)
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-v2")["status"],
                         "ACTIVE")

    def test_explicit_tag_retry_reconciles_pending_and_keeps_failures_pending(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        changes = {"purpose": "validation"}
        parent["status"] = "TAG_PENDING"
        parent["pending_tags"] = changes
        manifests.save(self.root, run)
        self.handler.tag_changes_match.return_value = False
        with patch.object(self.handler, "update_tags", side_effect=ValueError("tag failed")):
            with self.assertRaisesRegex(ValueError, "tag failed"):
                executor.retry_elbv2_tags(self.session, self.root, run["run_id"], parent["id"], changes)
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-v2")["status"],
                         "TAG_PENDING")
        self.handler.tag_changes_match.side_effect = [False, True]
        executor.retry_elbv2_tags(self.session, self.root, run["run_id"], parent["id"], changes)
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "elb-v2")
        self.assertEqual(parent["status"], "ACTIVE")
        self.assertNotIn("pending_tags", parent)
        self.assertEqual(self.parent_tags["purpose"], "validation")

    def test_explicit_tag_retry_rejects_protected_or_changed_changes(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        parent["status"] = "TAG_PENDING"
        parent["pending_tags"] = {"team": "other"}
        manifests.save(self.root, run)
        with self.assertRaisesRegex(ValueError, "Protected tags"):
            executor.retry_elbv2_tags(self.session, self.root, run["run_id"], parent["id"], {"team": "other"})
        with self.assertRaisesRegex(ValueError, "changed"):
            executor.retry_elbv2_tags(self.session, self.root, run["run_id"], parent["id"],
                                     {"purpose": "validation"})
        self.handler.update_tags.assert_not_called()

    def test_explicit_tag_retry_never_marks_unverified_changes_active(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        parent["status"] = "TAG_PENDING"
        parent["pending_tags"] = {"purpose": "validation"}
        manifests.save(self.root, run)
        self.handler.tag_changes_match.return_value = False
        with self.assertRaisesRegex(ValueError, "remain unverified"):
            executor.retry_elbv2_tags(self.session, self.root, run["run_id"], parent["id"],
                                     parent["pending_tags"])
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-v2")["status"],
                         "TAG_PENDING")

    def test_child_failure_leaves_parent_pending_without_retrying_unknown_delete(self):
        run = self.create_run()
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.parent_exists = False
        executor.recover(self.session, self.root, run["run_id"])
        saved = manifests.load(self.root, run["run_id"])
        security_group = self.networks["security-group"]
        with patch.object(security_group, "delete", side_effect=ValueError("cleanup failed")):
            with self.assertRaisesRegex(ValueError, "cleanup failed"):
                executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "elb-v2")
        self.assertEqual(parent["status"], "BUNDLE_CLEANUP_PENDING")
        self.assertTrue(any(item["status"] != "DELETED" for item in saved["resources"]
                            if item.get("managed_parent") == parent["key"]))
        with self.assertRaisesRegex(ValueError, "not verified active"):
            executor.change(self.session, self.root, saved, saved["resources"], "delete")

    def test_cleanup_resumes_after_a_child_deletion_was_checkpointed(self):
        run = self.create_run()
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.parent_exists = False
        executor.recover(self.session, self.root, run["run_id"])
        saved = manifests.load(self.root, run["run_id"])
        original_save = manifests.save

        def interrupt_after_checkpoint(root, manifest):
            original_save(root, manifest)
            if any(item["type"] == "security-group" and item["status"] == "DELETED"
                   for item in manifest["resources"]):
                raise RuntimeError("interrupted")

        with patch("aws_cli.executor.manifests.save", side_effect=interrupt_after_checkpoint):
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "elb-v2")
        self.assertEqual(parent["status"], "BUNDLE_CLEANUP_PENDING")
        executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-v2")["status"],
                         "DELETION_ASSUMED")
        self.assertTrue(all(item["status"] == "DELETED" for item in saved["resources"]
                            if item["type"] != "elb-v2"))

    def test_cleanup_rejects_reappearing_parent_and_incomplete_graph(self):
        run = self.create_run()
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.parent_exists = False
        executor.recover(self.session, self.root, run["run_id"])
        saved = manifests.load(self.root, run["run_id"])
        self.parent_exists = True
        with self.assertRaisesRegex(ValueError, "absence is unverified"):
            executor.change(self.session, self.root, saved, saved["resources"], "delete")
        self.assertEqual(self.events, ["elb-v2"])

        self.parent_exists = False
        parent = next(item for item in saved["resources"] if item["type"] == "elb-v2")
        parent["dependencies"].pop()
        manifests.save(self.root, saved)
        with self.assertRaisesRegex(ValueError, "cleanup graph is incomplete"):
            executor.change(self.session, self.root, saved, saved["resources"], "delete")
        self.assertEqual(self.events, ["elb-v2"])

    def test_network_bundle_creates_tags_and_cleans_up_its_recorded_target_group(self):
        nlb = NetworkLoadBalancerHandler()
        target = TargetGroupHandler()
        fake_target = _NetworkHandler("elb-v2-target-group", self.events)
        with patch.dict(registry.HANDLERS, {"elb-v2-network-handler": nlb,
                                            "elb-v2-target-group": target}), \
                patch.object(target, "create_for_listener", side_effect=lambda session, name, tags, deps, port:
                             fake_target.create(session, name, tags, deps)), \
                patch.object(target, "matches_identity", side_effect=fake_target.matches_identity), \
                patch.object(target, "unshared", return_value=True), \
                patch.object(target, "exists", side_effect=fake_target.exists), \
                patch.object(target, "read_tags", side_effect=fake_target.read_tags), \
                patch.object(target, "update_tags", side_effect=fake_target.update_tags), \
                patch.object(target, "ensure_deletable"), \
                patch.object(target, "delete", side_effect=fake_target.delete), \
                patch.object(nlb, "create", side_effect=self.create_parent), \
                patch.object(nlb, "initialize_bundle", side_effect=lambda session, resource_id, identity,
                             port, tags, checkpoint, target_arn: self.initialize_parent(
                                 session, resource_id, identity, port, tags, checkpoint)), \
                patch.object(nlb, "matches_identity", return_value=True), \
                patch.object(nlb, "matches_deletion_identity", return_value=True), \
                patch.object(nlb, "exists", side_effect=lambda *args: self.parent_exists), \
                patch.object(nlb, "state", return_value="active"), \
                patch.object(nlb, "read_tags", side_effect=lambda *args: dict(self.parent_tags)), \
                patch.object(nlb, "tag_changes_match", return_value=True), \
                patch.object(nlb, "update_tags", side_effect=self.update_parent_tags), \
                patch.object(nlb, "delete", side_effect=lambda *args: self.events.append("elb-v2")):
            plan = executor.load_balancer_plan(1, "network")
            run_id = executor.create(
                self.session, self.root, [item.kind for item in plan], {}, plan=plan,
                bundle={"listener_port": 8080, "lb_type": "network", "accept_best_effort": True},
            )
            run = manifests.load(self.root, run_id)
            parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
            group = next(item for item in run["resources"] if item["type"] == "elb-v2-target-group")
            self.assertEqual(group["managed_parent"], parent["key"])
            self.assertIn(group["key"], parent["dependencies"])
            executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "test"})
            self.assertEqual(fake_target.resources[group["id"]]["purpose"], "test")
            with self.assertRaisesRegex(ValueError, "Deletion is pending"):
                executor.change(self.session, self.root, run, run["resources"], "delete")
            self.parent_exists = False
            executor.recover(self.session, self.root, run_id)
            saved = manifests.load(self.root, run_id)
            executor.change(self.session, self.root, saved, saved["resources"], "delete")
            self.assertEqual(self.events[0], "elb-v2")
            self.assertLess(self.events.index("elb-v2-target-group"), self.events.index("vpc"))
            saved = manifests.load(self.root, run_id)
            self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-v2")["status"],
                             "DELETION_ASSUMED")
            self.assertTrue(all(item["status"] == "DELETED" for item in saved["resources"]
                                if item["type"] != "elb-v2"))

    def test_ambiguous_listener_creation_keeps_parent_checkpoint_and_is_not_retried(self):
        self.handler.initialize_bundle.side_effect = self.pending_listener_error
        with self.assertRaises(EndpointConnectionError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        self.assertEqual(parent["id"], "alb-arn")
        self.assertEqual(parent["status"], "UNVERIFIED")
        self.assertEqual(parent["listener_status"], "LISTENER_PENDING")
        self.handler.initialize_bundle.assert_called_once()
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("listener creation outcome unknown", results[-1])
        self.handler.initialize_bundle.assert_called_once()

    def test_interruption_before_listener_checkpoint_does_not_activate_parent(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        parent["status"] = "UNVERIFIED"
        parent.pop("listener_status")
        manifests.save(self.root, run)
        results, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("listener was not verified", results[-1])
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-v2")["status"],
                         "UNVERIFIED")

    def test_explicit_listener_rejection_is_recorded_as_failed(self):
        def reject_listener(session, resource_id, identity, listener_port, tags, checkpoint):
            checkpoint("LISTENER_PENDING", identity)
            raise ClientError({
                "Error": {"Code": "ValidationError"},
                "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-1"},
            }, "CreateListener")

        self.handler.initialize_bundle.side_effect = reject_listener
        with self.assertRaises(ClientError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        self.assertEqual(parent["status"], "FAILED")
        self.assertEqual(parent["listener_status"], "REJECTED")
        self.assertEqual(parent["listener_failure"], {
            "code": "ValidationError", "request_id": "request-1",
        })
        self.handler.initialize_bundle.assert_called_once()

    def test_cancelled_parent_cleanup_ignores_cancelled_children(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        children = [item for item in run["resources"] if item.get("managed_parent") == parent["key"]]
        cancelled_subnet = next(item for item in children if item["type"] == "subnet")
        self.networks["subnet"].resources.pop(cancelled_subnet["id"])
        cancelled_subnet.update(id=None, created=False, status="CANCELLED")
        cancelled_subnet.pop("creation_identity", None)
        parent.update(id=None, created=False, status="CANCELLED")
        parent.pop("creation_identity", None)
        manifests.save(self.root, run)

        selected = [parent] + [item for item in children if item["status"] != "CANCELLED"]
        executor.change(self.session, self.root, run, selected, "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(cancelled_subnet["status"], "CANCELLED")
        self.assertEqual([item["status"] for item in saved["resources"]
                          if item["status"] != "CANCELLED"], ["DELETED"] * 3)
        self.assertEqual(self.events[-1], "vpc")

    def pending_listener_error(self, session, resource_id, identity, listener_port, tags, checkpoint):
        checkpoint("LISTENER_PENDING", identity)
        raise EndpointConnectionError(endpoint_url="https://elasticloadbalancing.us-east-1.amazonaws.com")

    def test_missing_listener_configuration_is_rejected_before_resource_creation(self):
        plan = executor.load_balancer_plan(1)
        with self.assertRaisesRegex(ValueError, "explicit listener port"):
            executor.create(self.session, self.root, [item.kind for item in plan], {},
                            plan=plan, bundle={"listener_port": None, "lb_type": "application",
                                               "accept_best_effort": True})
        self.handler.create.assert_not_called()
        self.assertEqual(list(Path(self.root).glob("*.json")), [])

    def test_existing_bundle_mutation_is_blocked_before_any_resource_changes(self):
        run = self.create_run()
        with patch.dict(registry.BLOCKED, {"elb-v2": "cannot prove creation"}):
            for operation in ("tag", "delete"):
                with self.subTest(operation=operation):
                    with self.assertRaisesRegex(ValueError, "cannot prove"):
                        executor.change(self.session, self.root, run, run["resources"],
                                        operation, {"purpose": "test"} if operation == "tag" else None)
        self.assertEqual(self.events, [])
        self.assertNotIn("purpose", self.parent_tags)
        self.assertTrue(all(item["status"] == "ACTIVE"
                            for item in manifests.load(self.root, run["run_id"])["resources"]))

    def test_legacy_bundle_without_risk_acceptance_cannot_be_mutated(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "elb-v2")
        parent["bundle_config"].pop("accept_best_effort")
        manifests.save(self.root, run)
        for operation in ("tag", "delete"):
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(ValueError, "risk acceptance is missing"):
                    executor.change(self.session, self.root, run, run["resources"], operation,
                                    {"purpose": "test"} if operation == "tag" else None)
        self.assertEqual(self.events, [])


class ClassicLoadBalancerTests(unittest.TestCase):
    def setUp(self):
        self.handler = ClassicLoadBalancerHandler()
        self.session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test",
                                     region_name="us-east-1")
        self.client = self.handler.client(self.session)
        self.stubber = Stubber(self.client)
        self.stubber.activate()
        self.addCleanup(self.stubber.deactivate)
        client_patch = patch.object(self.handler, "client", return_value=self.client)
        client_patch.start()
        self.addCleanup(client_patch.stop)
        self.name = "cl" + "a" * 30
        self.tags = {"run-id": "run", "team": "omnitrix", "managed-by": "aws-resource-tool",
                     "created-by": "tester"}
        self.dependencies = {
            "v": Dependency("vpc", "vpc-1"), "s1": Dependency("subnet", "subnet-1"),
            "s2": Dependency("subnet", "subnet-2"), "g": Dependency("security-group", "sg-1"),
        }
        self.listener = {"Protocol": "TCP", "LoadBalancerPort": 8080,
                         "InstanceProtocol": "TCP", "InstancePort": 8080}
        self.description = {
            "LoadBalancerName": self.name, "DNSName": "internal-test.example",
            "VPCId": "vpc-1", "Subnets": ["subnet-1", "subnet-2"],
            "SecurityGroups": ["sg-1"], "Scheme": "internal",
            "CreatedTime": datetime(2026, 12, 9, tzinfo=timezone.utc), "Instances": [],
            "ListenerDescriptions": [{"Listener": self.listener, "PolicyNames": []}],
            "Policies": {"AppCookieStickinessPolicies": [], "LBCookieStickinessPolicies": [],
                         "OtherPolicies": []},
        }
        self.params = {"LoadBalancerName": self.name, "Scheme": "internal",
                       "Subnets": ["subnet-1", "subnet-2"], "SecurityGroups": ["sg-1"],
                       "Listeners": [self.listener],
                       "Tags": [{"Key": key, "Value": value}
                                for key, value in sorted({**self.tags, "Name": self.name}.items())]}

    def receipt(self):
        self.stubber.add_response("create_load_balancer", {"DNSName": "internal-test.example"}, self.params)
        return self.handler.create_with_port(self.session, self.name, self.tags, self.dependencies, 8080)

    def describe(self, description):
        self.stubber.add_response("describe_load_balancers",
                                  {"LoadBalancerDescriptions": [description]},
                                  {"LoadBalancerNames": [self.name]})

    def test_service_model_lifecycle_and_name_addressed_tagging(self):
        receipt = self.receipt()
        self.describe(self.description)
        identity = self.handler.capture_identity(self.session, receipt.resource_id, receipt.identity)
        self.describe(self.description)
        self.assertTrue(self.handler.matches_identity(self.session, self.name, identity))
        tags = [{"Key": key, "Value": value} for key, value in sorted(self.tags.items())]
        self.stubber.add_response("describe_tags", {"TagDescriptions": [
            {"LoadBalancerName": self.name, "Tags": tags}]}, {"LoadBalancerNames": [self.name]})
        self.assertEqual(self.handler.read_tags(self.session, self.name), self.tags)
        self.stubber.add_response("add_tags", {}, {"LoadBalancerNames": [self.name],
                                                    "Tags": [{"Key": "purpose", "Value": "validation"}]})
        self.stubber.add_response("remove_tags", {}, {"LoadBalancerNames": [self.name],
                                                       "Tags": [{"Key": "old"}]})
        self.handler.update_tags(self.session, self.name, {"purpose": "validation", "old": None})
        self.stubber.add_response("delete_load_balancer", {}, {"LoadBalancerName": self.name})
        self.handler.delete(self.session, self.name)
        self.stubber.add_client_error("describe_load_balancers", service_error_code="LoadBalancerNotFound",
                                      expected_params={"LoadBalancerNames": [self.name]})
        self.assertFalse(self.handler.exists(self.session, self.name))
        self.stubber.assert_no_pending_responses()
        self.assertEqual(self.client.meta.config.retries["total_max_attempts"], 1)

    def test_replacement_and_unexpected_instances_fail_identity(self):
        receipt = self.receipt()
        self.describe(self.description)
        identity = self.handler.capture_identity(self.session, self.name, receipt.identity)
        replacement = dict(self.description, CreatedTime=datetime(2026, 12, 10, tzinfo=timezone.utc))
        self.describe(replacement)
        self.assertFalse(self.handler.matches_identity(self.session, self.name, identity))
        self.describe(dict(self.description, Instances=[{"InstanceId": "i-123"}]))
        self.assertFalse(self.handler.matches_identity(self.session, self.name, identity))
        self.stubber.assert_no_pending_responses()

    def test_ambiguous_create_and_delete_are_not_retried(self):
        self.stubber.add_client_error("create_load_balancer", service_error_code="InternalFailure",
                                      http_status_code=500, expected_params=self.params)
        with self.assertRaises(ClientError):
            self.handler.create_with_port(self.session, self.name, self.tags, self.dependencies, 8080)
        self.stubber.add_client_error("delete_load_balancer", service_error_code="InternalFailure",
                                      http_status_code=500, expected_params={"LoadBalancerName": self.name})
        with self.assertRaises(ClientError):
            self.handler.delete(self.session, self.name)
        self.stubber.assert_no_pending_responses()


class ClassicBundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.session = Mock(region_name="us-east-1")
        self.client = Mock()
        self.session.client.return_value = self.client
        self.handler = ClassicLoadBalancerHandler()
        self.events = []
        self.networks = {kind: _NetworkHandler(kind, self.events)
                         for kind in ("vpc", "subnet", "security-group")}
        self.parent_present = True
        self.clock = 0
        self.tags = {}
        self.description = None
        self.client.create_load_balancer.side_effect = self.create_parent
        self.client.describe_load_balancers.side_effect = self.describe_parent
        self.client.describe_tags.side_effect = lambda **kwargs: {
            "TagDescriptions": [{"LoadBalancerName": self.description["LoadBalancerName"],
                                 "Tags": [{"Key": key, "Value": value}
                                          for key, value in self.tags.items()]}]}
        self.client.add_tags.side_effect = lambda LoadBalancerNames, Tags: self.tags.update(
            {item["Key"]: item["Value"] for item in Tags})
        self.client.delete_load_balancer.side_effect = lambda **kwargs: self.events.append("elb-classic")
        patches = [
            patch.dict(registry.HANDLERS, {**registry.HANDLERS, **self.networks,
                                          "elb-classic": self.handler}, clear=True),
            patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}),
            patch("aws_cli.executor.monotonic", side_effect=lambda: self.clock),
            patch("aws_cli.executor.sleep", side_effect=self.advance_clock),
            patch.object(ApplicationLoadBalancerHandler, "availability_zones",
                         return_value=["us-east-1a", "us-east-1b"]),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def advance_clock(self, seconds):
        self.clock += seconds

    def create_parent(self, **kwargs):
        self.tags = {item["Key"]: item["Value"] for item in kwargs["Tags"]}
        self.description = {
            "LoadBalancerName": kwargs["LoadBalancerName"], "DNSName": "internal-test.example",
            "VPCId": "vpc-1", "Subnets": kwargs["Subnets"], "SecurityGroups": kwargs["SecurityGroups"],
            "Scheme": "internal", "CreatedTime": datetime(2026, 12, 9, tzinfo=timezone.utc),
            "Instances": [], "ListenerDescriptions": [{"Listener": kwargs["Listeners"][0], "PolicyNames": []}],
            "Policies": {"AppCookieStickinessPolicies": [], "LBCookieStickinessPolicies": [],
                         "OtherPolicies": []},
        }
        return {"DNSName": "internal-test.example"}

    def describe_parent(self, **kwargs):
        return {"LoadBalancerDescriptions": [self.description] if self.parent_present else []}

    def create_run(self):
        plan = executor.load_balancer_plan(1, "classic")
        run_id = executor.create(self.session, self.root, [item.kind for item in plan], {},
                                 plan=plan, bundle={"listener_port": 8080, "lb_type": "classic",
                                                    "accept_best_effort": True})
        return manifests.load(self.root, run_id)

    def test_tag_and_asynchronous_graph_cleanup(self):
        run = self.create_run()
        parent = next(item for item in run["resources"] if item["type"] == "elb-classic")
        self.assertEqual(parent["status"], "ACTIVE")
        self.assertEqual(parent["id"], parent["name"])
        self.assertIn("CreatedTime", json.loads(parent["creation_identity"]))
        executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "validation"})
        self.assertEqual(self.tags["purpose"], "validation")
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.assertEqual(self.events, ["elb-classic"])
        self.parent_present = False
        executor.recover(self.session, self.root, run["run_id"])
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "elb-classic")
        self.assertEqual(parent["status"], "BUNDLE_CLEANUP_PENDING")
        executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-classic")["status"],
                         "DELETION_ASSUMED")
        self.assertEqual(self.events[-1], "vpc")
        self.assertTrue(all(item["status"] == "DELETED" for item in saved["resources"]
                            if item.get("managed_parent") == parent["key"]))

    def test_single_cli_delete_waits_and_cleans_the_whole_graph(self):
        run = self.create_run()
        group = self.networks["security-group"]
        original_delete = group.delete
        original_exists = group.exists
        rejection = ClientError({
            "Error": {"Code": "DependencyViolation", "Message": "group is in use"},
            "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-123"},
        }, "DeleteSecurityGroup")
        attempts = []

        def delete_group(*args):
            attempts.append(args)
            if len(attempts) == 1:
                raise rejection
            return original_delete(*args)

        def advance(seconds):
            self.advance_clock(seconds)
            self.parent_present = False

        def group_exists(session, resource_id):
            return original_exists(session, resource_id) or (
                "security-group" in self.events and self.clock < 30)

        output = io.StringIO()
        with patch.object(group, "delete", side_effect=delete_group), \
                patch.object(group, "exists", side_effect=group_exists), \
                patch("aws_cli.executor.sleep", side_effect=advance), \
                patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                patch("sys.stdout", output):
            self.assertEqual(main(["delete", "--run", run["run_id"], "--yes"]), 0)
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(self.events, ["elb-classic", "security-group", "subnet", "subnet", "vpc"])
        self.assertEqual(len(attempts), 2)
        self.assertEqual(self.clock, 30)
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-classic")["status"],
                         "DELETION_ASSUMED")
        self.assertTrue(all(item["status"] == "DELETED" for item in saved["resources"]
                            if item.get("managed_parent")))
        self.assertIn("deletion remains best-effort", output.getvalue())

    def test_parent_timeout_leaves_all_children_untouched(self):
        run = self.create_run()
        with self.assertRaisesRegex(ValueError, "cleanup wait timed out"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(self.clock, 300)
        self.assertEqual(self.events, ["elb-classic"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-classic")["status"],
                         "DELETE_PENDING")
        self.assertTrue(all(item["status"] == "ACTIVE" for item in saved["resources"]
                            if item.get("managed_parent")))

    def test_child_absence_timeout_blocks_remaining_cleanup(self):
        run = self.create_run()
        group = self.networks["security-group"]
        original_exists = group.exists
        self.client.delete_load_balancer.side_effect = lambda **kwargs: (
            self.events.append("elb-classic"), setattr(self, "parent_present", False))
        with patch.object(group, "exists", side_effect=lambda session, resource_id:
                          original_exists(session, resource_id) or "security-group" in self.events):
            with self.assertRaisesRegex(ValueError, "cleanup wait timed out"):
                executor.change(self.session, self.root, run, run["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        group_record = next(item for item in saved["resources"] if item["type"] == "security-group")
        self.assertEqual(self.clock, 300)
        self.assertEqual(self.events, ["elb-classic", "security-group"])
        self.assertEqual(group_record["status"], "DELETE_PENDING")
        self.assertTrue(group_record["delete_acknowledged"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-classic")["status"],
                         "BUNDLE_CLEANUP_PENDING")

    def test_retry_rechecks_ownership_after_wait(self):
        run = self.create_run()
        group = self.networks["security-group"]
        rejection = ClientError({
            "Error": {"Code": "DependencyViolation", "Message": "group is in use"},
            "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-123"},
        }, "DeleteSecurityGroup")
        self.client.delete_load_balancer.side_effect = lambda **kwargs: (
            self.events.append("elb-classic"), setattr(self, "parent_present", False))

        def change_owner(seconds):
            self.advance_clock(seconds)
            for tags in group.resources.values():
                tags["run-id"] = "other"

        with patch.object(group, "delete", side_effect=rejection) as delete, \
                patch("aws_cli.executor.sleep", side_effect=change_owner):
            with self.assertRaisesRegex(ValueError, "ownership"):
                executor.change(self.session, self.root, run, run["resources"], "delete")
            delete.assert_called_once()
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(self.events, ["elb-classic"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "security-group")["status"],
                         "ACTIVE")

    def test_retry_stops_if_parent_reappears_during_wait(self):
        run = self.create_run()
        group = self.networks["security-group"]
        rejection = ClientError({
            "Error": {"Code": "DependencyViolation", "Message": "group is in use"},
            "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-123"},
        }, "DeleteSecurityGroup")
        self.client.delete_load_balancer.side_effect = lambda **kwargs: (
            self.events.append("elb-classic"), setattr(self, "parent_present", False))

        def reappear(seconds):
            self.advance_clock(seconds)
            self.parent_present = True

        with patch.object(group, "delete", side_effect=rejection) as delete, \
                patch("aws_cli.executor.sleep", side_effect=reappear):
            with self.assertRaisesRegex(ValueError, "absence is unverified"):
                executor.change(self.session, self.root, run, run["resources"], "delete")
            delete.assert_called_once()
        self.assertEqual(self.events, ["elb-classic"])

    def test_ambiguous_create_preserves_planned_name_without_retry(self):
        self.client.create_load_balancer.side_effect = EndpointConnectionError(endpoint_url="https://example.invalid")
        with self.assertRaises(EndpointConnectionError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        parent = next(item for item in run["resources"] if item["type"] == "elb-classic")
        self.assertEqual(parent["status"], "CREATING")
        self.assertRegex(parent["name"], r"^cl[0-9a-f]{30}$")
        result, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertTrue(any("uncertain creation" in item for item in result))
        self.assertEqual(self.client.create_load_balancer.call_count, 1)

    def test_interrupted_identity_capture_recovers_from_checkpointed_dns(self):
        original = self.client.describe_load_balancers.side_effect
        self.client.describe_load_balancers.side_effect = EndpointConnectionError(
            endpoint_url="https://example.invalid")
        with self.assertRaises(EndpointConnectionError):
            self.create_run()
        run = manifests.inventory(self.root)[0]
        parent = next(item for item in run["resources"] if item["type"] == "elb-classic")
        self.assertEqual(parent["status"], "UNVERIFIED")
        self.assertEqual(json.loads(parent["creation_identity"])["DNSName"], "internal-test.example")
        self.assertNotIn("CreatedTime", json.loads(parent["creation_identity"]))
        self.client.describe_load_balancers.side_effect = original
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertFalse(unresolved)
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "elb-classic")
        self.assertEqual(parent["status"], "ACTIVE")
        self.assertIn("CreatedTime", json.loads(parent["creation_identity"]))
        self.assertEqual(self.client.create_load_balancer.call_count, 1)

    def test_owner_or_generation_mismatch_blocks_mutation(self):
        run = self.create_run()
        self.tags["run-id"] = "other"
        with self.assertRaisesRegex(ValueError, "ownership"):
            executor.change(self.session, self.root, run, run["resources"], "tag", {"purpose": "test"})
        self.tags["run-id"] = run["run_id"]
        self.description["CreatedTime"] = datetime(2026, 12, 10, tzinfo=timezone.utc)
        with self.assertRaisesRegex(ValueError, "identity has changed"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.client.add_tags.assert_not_called()
        self.client.delete_load_balancer.assert_not_called()

    def test_unknown_delete_is_not_retried_or_treated_as_absence(self):
        run = self.create_run()
        self.client.delete_load_balancer.side_effect = EndpointConnectionError(
            endpoint_url="https://example.invalid")
        with self.assertRaises(EndpointConnectionError):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.parent_present = False
        result, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertTrue(any("deletion outcome unknown" in item for item in result))
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "elb-classic")
        self.assertEqual(parent["status"], "DELETE_PENDING")
        self.assertEqual(self.client.delete_load_balancer.call_count, 1)
        self.assertEqual(self.events, [])

    def test_failed_child_cleanup_keeps_parent_pending(self):
        run = self.create_run()
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.parent_present = False
        executor.recover(self.session, self.root, run["run_id"])
        saved = manifests.load(self.root, run["run_id"])
        with patch.object(self.networks["security-group"], "delete", side_effect=ValueError("cleanup failed")):
            with self.assertRaisesRegex(ValueError, "cleanup failed"):
                executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        parent = next(item for item in saved["resources"] if item["type"] == "elb-classic")
        self.assertEqual(parent["status"], "BUNDLE_CLEANUP_PENDING")
        self.assertEqual(self.events, ["elb-classic"])

    def test_dependency_rejection_allows_later_cli_cleanup(self):
        run = self.create_run()
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.parent_present = False
        executor.recover(self.session, self.root, run["run_id"])
        saved = manifests.load(self.root, run["run_id"])
        rejection = ClientError({
            "Error": {"Code": "DependencyViolation", "Message": "group is in use"},
            "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-123"},
        }, "DeleteSecurityGroup")
        group = self.networks["security-group"]
        started = self.clock
        with patch.object(group, "delete", side_effect=rejection) as delete:
            with self.assertRaisesRegex(ValueError, "cleanup wait timed out"):
                executor.change(self.session, self.root, saved, saved["resources"], "delete")
            self.assertEqual(delete.call_count, 30)
        self.assertEqual(self.clock - started, 300)
        saved = manifests.load(self.root, run["run_id"])
        security_group = next(item for item in saved["resources"] if item["type"] == "security-group")
        self.assertEqual(security_group["status"], "ACTIVE")
        self.assertEqual(security_group["delete_rejection"],
                         {"code": "DependencyViolation", "request_id": "request-123"})
        parent = next(item for item in saved["resources"] if item["type"] == "elb-classic")
        self.assertEqual(parent["status"], "BUNDLE_CLEANUP_PENDING")
        self.assertEqual(self.events, ["elb-classic"])
        self.parent_present = True
        with self.assertRaisesRegex(ValueError, "absence is unverified"):
            executor.change(self.session, self.root, saved, saved["resources"], "delete")
        self.parent_present = False
        group.resources[security_group["id"]]["run-id"] = "other"
        with self.assertRaisesRegex(ValueError, "ownership"):
            executor.change(self.session, self.root, saved, saved["resources"], "delete")
        group.resources[security_group["id"]]["run-id"] = run["run_id"]
        output = io.StringIO()
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                patch("sys.stdout", output):
            self.assertEqual(main(["delete", "--run", run["run_id"], "--yes"]), 0)
        self.assertIn("deletion remains best-effort", output.getvalue())
        saved = manifests.load(self.root, run["run_id"])
        self.assertEqual(next(item for item in saved["resources"] if item["type"] == "elb-classic")["status"],
                         "DELETION_ASSUMED")
        self.assertEqual(self.events, ["elb-classic", "security-group", "subnet", "subnet", "vpc"])

    def test_unverified_security_group_rejection_stays_pending(self):
        run = self.create_run()
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.parent_present = False
        executor.recover(self.session, self.root, run["run_id"])
        saved = manifests.load(self.root, run["run_id"])
        rejection = ClientError({
            "Error": {"Code": "DependencyViolation", "Message": "group is in use"},
            "ResponseMetadata": {"HTTPStatusCode": 400},
        }, "DeleteSecurityGroup")
        with patch.object(self.networks["security-group"], "delete", side_effect=rejection) as delete:
            with self.assertRaises(ClientError):
                executor.change(self.session, self.root, saved, saved["resources"], "delete")
            delete.assert_called_once()
        saved = manifests.load(self.root, run["run_id"])
        security_group = next(item for item in saved["resources"] if item["type"] == "security-group")
        self.assertEqual(security_group["status"], "DELETE_PENDING")
        self.assertNotIn("delete_rejection", security_group)
        with self.assertRaisesRegex(ValueError, "whole managed group"):
            executor.change(self.session, self.root, saved,
                            [item for item in saved["resources"] if item["status"] != "DELETE_PENDING"], "delete")
        self.assertEqual(self.events, ["elb-classic"])

    def test_unknown_retry_clears_previous_rejection_and_is_not_retried(self):
        run = self.create_run()
        with self.assertRaisesRegex(ValueError, "Deletion is pending"):
            executor.change(self.session, self.root, run, run["resources"], "delete")
        self.parent_present = False
        executor.recover(self.session, self.root, run["run_id"])
        saved = manifests.load(self.root, run["run_id"])
        rejection = ClientError({
            "Error": {"Code": "DependencyViolation", "Message": "group is in use"},
            "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "request-123"},
        }, "DeleteSecurityGroup")
        group = self.networks["security-group"]
        with patch.object(group, "delete", side_effect=rejection):
            with self.assertRaisesRegex(ValueError, "cleanup wait timed out"):
                executor.change(self.session, self.root, saved, saved["resources"], "delete")
        saved = manifests.load(self.root, run["run_id"])
        with patch.object(group, "delete", side_effect=EndpointConnectionError(
                endpoint_url="https://example.invalid")) as delete:
            with self.assertRaises(EndpointConnectionError):
                executor.change(self.session, self.root, saved, saved["resources"], "delete")
            delete.assert_called_once()
        saved = manifests.load(self.root, run["run_id"])
        security_group = next(item for item in saved["resources"] if item["type"] == "security-group")
        self.assertEqual(security_group["status"], "DELETE_PENDING")
        self.assertNotIn("delete_rejection", security_group)
        _, unresolved = executor.recover(self.session, self.root, run["run_id"])
        self.assertTrue(unresolved)
        self.assertEqual(self.events, ["elb-classic"])


class ResourceSelectionTests(unittest.TestCase):
    def test_network_dry_run_previews_managed_target_without_aws_mutations(self):
        session = Mock(region_name="us-east-1")
        output = io.StringIO()
        with patch("aws_cli.cli.create_session", return_value=session), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}), \
                patch("sys.stdout", output):
            result = main(["create", "--types", "elb-v2", "--lb-type", "network",
                           "--listener-port", "8080", "--dry-run"])
        self.assertEqual(result, 0)
        self.assertIn("elb-v2-target-group", output.getvalue())
        self.assertIn("empty target group", output.getvalue())
        session.client.assert_not_called()

    def test_elbv2_risk_acceptance_is_required_even_with_yes(self):
        with patch("aws_cli.cli.create_session") as create_session, \
                patch("builtins.input", return_value="n"), patch("sys.stdout", io.StringIO()):
            result = main(["create", "--types", "elb-v2", "--listener-port", "8080", "--yes"])
            self.assertEqual(result, 0)
            create_session.assert_not_called()

    def test_internal_target_group_is_not_directly_selectable(self):
        with patch("aws_cli.cli.create_session") as create_session, patch("sys.stderr", io.StringIO()):
            self.assertEqual(main(["create", "--types", "elb-v2-target-group", "--yes"]), 1)
            create_session.assert_not_called()

    def test_missing_listener_configuration_is_blocked_before_session(self):
        blockers = {key: value for key, value in registry.BLOCKED.items() if key != "elb-v2"}
        with patch.dict(registry.BLOCKED, blockers, clear=True), \
                patch("aws_cli.cli.create_session") as create_session:
            output = io.StringIO()
            with patch("sys.stderr", output):
                self.assertEqual(main(["create", "--types", "elb-v2", "--yes"]), 1)
            self.assertIn("explicit listener port", output.getvalue())
            create_session.assert_not_called()

            output = io.StringIO()
            with patch("sys.stderr", output):
                self.assertEqual(main(["create", "--types", "elb-classic", "--yes"]), 1)
            self.assertIn("explicit listener port", output.getvalue())
            create_session.assert_not_called()

    def test_classic_risk_acceptance_is_required_even_with_yes(self):
        with patch("aws_cli.cli.create_session") as create_session, \
                patch("builtins.input", return_value="n"), patch("sys.stdout", io.StringIO()):
            result = main(["create", "--types", "elb-classic", "--listener-port", "8080", "--yes"])
            self.assertEqual(result, 0)
            create_session.assert_not_called()

    def test_classic_dry_run_and_reject_mismatched_options(self):
        session = Mock(region_name="us-east-1")
        output = io.StringIO()
        with patch("aws_cli.cli.create_session", return_value=session), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}), \
                patch("sys.stdout", output):
            result = main(["create", "--types", "elb-classic", "--listener-port", "8080", "--dry-run"])
        self.assertEqual(result, 0)
        self.assertIn("TCP with no registered instances", output.getvalue())
        self.assertIn("name collisions", output.getvalue())
        session.client.assert_not_called()
        with patch("aws_cli.cli.create_session") as create_session, patch("sys.stderr", io.StringIO()):
            self.assertEqual(main(["create", "--types", "elb-classic", "--listener-port", "8080",
                                   "--lb-type", "network", "--yes"]), 1)
            create_session.assert_not_called()


if __name__ == "__main__":
    unittest.main()
