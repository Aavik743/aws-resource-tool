"""Offline request and evidence tests for ECS resource handlers."""

import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import boto3
from botocore.config import Config
from botocore.stub import Stubber

from aws_cli.handlers.ecs import (
    ECSClusterHandler,
    ECSServiceHandler,
    ECSTaskDefinitionHandler,
    _validate_execution_policy,
)
from aws_cli.models import Dependency

ACCOUNT = "325880643273"
REGION = "us-east-1"
IMAGE = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/aws-resource/validation@sha256:{'a' * 64}"
REPOSITORY_ARN = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/aws-resource/validation"
EXECUTION_ROLE = f"arn:aws:iam::{ACCOUNT}:role/aws-resource-ecs-execution"
TASK_ROLE = f"arn:aws:iam::{ACCOUNT}:role/aws-resource-ecs-task"
CLUSTER = f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/aws-resource-cluster"
TASK_DEFINITION = f"arn:aws:ecs:{REGION}:{ACCOUNT}:task-definition/aws-resource-task:1"
SERVICE = f"arn:aws:ecs:{REGION}:{ACCOUNT}:service/aws-resource-cluster/aws-resource-service"
VPC = "vpc-0123456789abcdef0"
SUBNETS = ["subnet-0123456789abcdef0", "subnet-1123456789abcdef0"]
SECURITY_GROUP = "sg-0123456789abcdef0"
CREATED = datetime(2026, 12, 10, tzinfo=timezone.utc)
TAGS = [{"key": "managed-by", "value": "aws-resource-tool"}, {"key": "name", "value": "resource"}]


class OfflineSession:
    def __init__(self):
        boto = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                             region_name=REGION)
        self.region_name = REGION
        self.calls = []
        self.clients = {
            "ecs": boto.client("ecs", config=Config(retries={"total_max_attempts": 1})),
            "iam": boto.client("iam", config=Config(retries={"total_max_attempts": 1})),
            "ecr": boto.client("ecr", config=Config(retries={"total_max_attempts": 1})),
            "ec2": boto.client("ec2", config=Config(retries={"total_max_attempts": 1})),
        }

    def client(self, name, **_kwargs):
        self.calls.append((name, _kwargs))
        return self.clients[name]


def task_definition(status="ACTIVE"):
    return {
        "taskDefinitionArn": TASK_DEFINITION,
        "family": "aws-resource-task",
        "revision": 1,
        "status": status,
        "taskRoleArn": TASK_ROLE,
        "executionRoleArn": EXECUTION_ROLE,
        "networkMode": "awsvpc",
        "requiresCompatibilities": ["FARGATE"],
        "cpu": "256",
        "memory": "512",
        "containerDefinitions": [{
            "name": "validation", "image": IMAGE, "essential": True,
        }],
        "volumes": [],
    }


def service(status="ACTIVE"):
    return {
        "serviceArn": SERVICE,
        "serviceName": "aws-resource-service",
        "clusterArn": CLUSTER,
        "taskDefinition": TASK_DEFINITION,
        "status": status,
        "desiredCount": 0,
        "runningCount": 0,
        "pendingCount": 0,
        "launchType": "FARGATE",
        "platformVersion": "LATEST",
        "schedulingStrategy": "REPLICA",
        "networkConfiguration": {"awsvpcConfiguration": {
            "subnets": SUBNETS, "securityGroups": [SECURITY_GROUP], "assignPublicIp": "DISABLED",
        }},
        "deploymentController": {"type": "ECS"},
        "loadBalancers": [],
        "serviceRegistries": [],
        "capacityProviderStrategy": [],
        "createdAt": CREATED,
    }


class ECSRequestTests(unittest.TestCase):
    def setUp(self):
        self.session = OfflineSession()
        self.ecs_stub = Stubber(self.session.clients["ecs"])
        self.ecs_stub.activate()
        self.addCleanup(self.ecs_stub.deactivate)

    def test_cluster_create_uses_only_tags_and_records_response_arn_and_request_id(self):
        self.ecs_stub.add_response("create_cluster", {
            "cluster": {
                "clusterArn": CLUSTER, "clusterName": "aws-resource-cluster",
                "capacityProviders": [], "defaultCapacityProviderStrategy": [],
            },
            "ResponseMetadata": {"RequestId": "request-1"},
        }, {
            "clusterName": "aws-resource-cluster",
            "tags": [
                {"key": "managed-by", "value": "aws-resource-tool"},
                {"key": "name", "value": "aws-resource-cluster"},
            ],
        })
        receipt = ECSClusterHandler().create(
            self.session, "aws-resource-cluster", {"managed-by": "aws-resource-tool"}, {})
        self.assertEqual(receipt.resource_id, CLUSTER)
        self.assertEqual(json.loads(receipt.identity), {
            "arn": CLUSTER, "name": "aws-resource-cluster", "request_id": "request-1",
        })
        self.ecs_stub.assert_no_pending_responses()
        config = self.session.calls[-1][1]["config"]
        self.assertEqual(config.retries["total_max_attempts"], 1)

    def test_cluster_returned_id_survives_missing_response_evidence(self):
        self.ecs_stub.add_response("create_cluster", {
            "cluster": {"clusterArn": CLUSTER, "clusterName": "aws-resource-cluster"},
        }, {
            "clusterName": "aws-resource-cluster",
            "tags": [{"key": "name", "value": "aws-resource-cluster"}],
        })
        receipt = ECSClusterHandler().create(self.session, "aws-resource-cluster", {}, {})
        self.assertEqual(receipt.resource_id, CLUSTER)
        self.assertEqual(receipt.identity, "")
        self.ecs_stub.assert_no_pending_responses()

    def test_execution_permissions_can_be_split_between_scoped_policies(self):
        from aws_cli.handlers.ecs import _validate_trust_and_permissions
        documents = [
            {"Statement": {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"}},
            {"Statement": {"Effect": "Allow",
                           "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                           "Resource": REPOSITORY_ARN}},
        ]
        with patch("aws_cli.handlers.ecs._trust_role", return_value=("role", {})), \
                patch("aws_cli.handlers.ecs._role_permissions", return_value=(documents, [])):
            _validate_trust_and_permissions(self.session, EXECUTION_ROLE, {"repository_arn": REPOSITORY_ARN})

    def test_cluster_only_exact_missing_failure_is_absence(self):
        self.ecs_stub.add_response("describe_clusters", {
            "clusters": [], "failures": [{"arn": CLUSTER, "reason": "MISSING"}],
        }, {"clusters": [CLUSTER]})
        self.assertFalse(ECSClusterHandler().exists(self.session, CLUSTER))
        self.ecs_stub.add_response("describe_clusters", {
            "clusters": [], "failures": [{"arn": CLUSTER, "reason": "ACCESS_DENIED"}],
        }, {"clusters": [CLUSTER]})
        with self.assertRaisesRegex(ValueError, "unverified failure"):
            ECSClusterHandler().exists(self.session, CLUSTER)
        self.ecs_stub.assert_no_pending_responses()

    def test_cluster_malformed_description_is_not_absence(self):
        self.ecs_stub.add_response("describe_clusters", {"clusters": [], "failures": []},
                                   {"clusters": [CLUSTER]})
        with self.assertRaisesRegex(ValueError, "documented MISSING"):
            ECSClusterHandler().exists(self.session, CLUSTER)

    def test_cluster_creation_has_no_dependency_and_delete_refuses_nonempty(self):
        handler = ECSClusterHandler()
        with self.assertRaisesRegex(ValueError, "no dependencies"):
            handler.create(self.session, "cluster", {}, {"one": Dependency("vpc", VPC)})
        response = {
            "clusterArn": CLUSTER, "clusterName": "aws-resource-cluster", "status": "ACTIVE",
            "registeredContainerInstancesCount": 0, "runningTasksCount": 1,
            "pendingTasksCount": 0, "capacityProviders": [],
            "defaultCapacityProviderStrategy": [],
        }
        self.ecs_stub.add_response("describe_clusters",
                                   {"clusters": [response], "failures": []},
                                   {"clusters": [CLUSTER]})
        with self.assertRaisesRegex(ValueError, "tasks, capacity"):
            handler.delete(self.session, CLUSTER)
        self.ecs_stub.assert_no_pending_responses()

    def test_cluster_deletion_requires_inactive_and_empty_dependencies(self):
        handler = ECSClusterHandler()
        identity = json.dumps({
            "arn": CLUSTER, "name": "aws-resource-cluster", "request_id": "create-1",
        })
        active = {
            "clusterArn": CLUSTER, "status": "ACTIVE", "registeredContainerInstancesCount": 0,
            "runningTasksCount": 0, "pendingTasksCount": 0,
        }
        self.ecs_stub.add_response("describe_clusters", {
            "clusters": [active], "failures": [],
        }, {"clusters": [CLUSTER]})
        self.assertFalse(handler.deletion_observation(self.session, CLUSTER, identity))
        missing = {"clusters": [], "failures": [{"arn": CLUSTER, "reason": "MISSING"}]}
        self.ecs_stub.add_response("describe_clusters", missing, {"clusters": [CLUSTER]})
        self.ecs_stub.add_response("list_services", {"serviceArns": []}, {"cluster": CLUSTER})
        for status in ("ACTIVE", "DRAINING", "REGISTERING", "DEREGISTERING", "REGISTRATION_FAILED"):
            self.ecs_stub.add_response("list_container_instances", {"containerInstanceArns": []},
                                       {"cluster": CLUSTER, "status": status})
        for status in ("RUNNING", "PENDING", "STOPPED"):
            self.ecs_stub.add_response("list_tasks", {"taskArns": []},
                                       {"cluster": CLUSTER, "desiredStatus": status})
        self.assertTrue(handler.deletion_observation(self.session, CLUSTER, identity))
        self.ecs_stub.assert_no_pending_responses()

    def test_inactive_cluster_cleanup_does_not_read_unavailable_tags(self):
        identity = json.dumps({
            "arn": CLUSTER, "name": "aws-resource-cluster", "request_id": "create-1",
        })
        self.ecs_stub.add_response("describe_clusters", {
            "clusters": [{"clusterArn": CLUSTER, "status": "INACTIVE",
                          "registeredContainerInstancesCount": 0,
                          "runningTasksCount": 0, "pendingTasksCount": 0}],
            "failures": [],
        }, {"clusters": [CLUSTER]})
        self.ecs_stub.add_response("list_services", {"serviceArns": []}, {"cluster": CLUSTER})
        self.ecs_stub.add_client_error("list_container_instances",
                                      service_error_code="ClusterNotFoundException",
                                      expected_params={"cluster": CLUSTER, "status": "ACTIVE"})
        self.ecs_stub.add_client_error("list_tasks", service_error_code="ClusterNotFoundException",
                                      expected_params={"cluster": CLUSTER, "desiredStatus": "RUNNING"})
        self.assertTrue(ECSClusterHandler().deletion_observation(
            self.session, CLUSTER, identity, {"run-id": "tracked-run"}))
        self.ecs_stub.assert_no_pending_responses()

    def test_task_config_requires_digest_and_allowed_role_prefix(self):
        handler = ECSTaskDefinitionHandler()
        config = {"image": IMAGE, "execution_role_arn": EXECUTION_ROLE,
                  "task_role_arn": TASK_ROLE, "accept_best_effort": True,
                  "accept_best_effort_cleanup": True}
        self.assertEqual(handler.validate_config(config)["repository_arn"], REPOSITORY_ARN)
        with self.assertRaisesRegex(ValueError, "immutable SHA-256"):
            handler.validate_config({**config, "image": IMAGE.split("@")[0] + ":latest"})
        with self.assertRaisesRegex(ValueError, "aws-resource-ecs"):
            handler.validate_config({**config, "task_role_arn": f"arn:aws:iam::{ACCOUNT}:role/other"})
        with self.assertRaisesRegex(ValueError, "the selected region"):
            from aws_cli.handlers.ecs import _image_config
            _image_config({**config, "image": IMAGE.replace("us-east-1", "eu-west-1")}, REGION)

    def test_task_definition_registers_minimal_fargate_config_and_revision_receipt(self):
        handler = ECSTaskDefinitionHandler()
        self.ecs_stub.add_response("register_task_definition", {
            "taskDefinition": task_definition(),
        }, {
            "family": "aws-resource-task",
            "taskRoleArn": TASK_ROLE,
            "executionRoleArn": EXECUTION_ROLE,
            "networkMode": "awsvpc",
            "containerDefinitions": [{
                "name": "validation", "image": IMAGE, "essential": True,
            }],
            "requiresCompatibilities": ["FARGATE"],
            "cpu": "256",
            "memory": "512",
            "tags": [
                {"key": "managed-by", "value": "aws-resource-tool"},
                {"key": "name", "value": "aws-resource-task"},
            ],
        })
        receipt = handler.create_configured(self.session, "aws-resource-task", {
            "managed-by": "aws-resource-tool",
        }, {}, {"image": IMAGE, "execution_role_arn": EXECUTION_ROLE,
                "task_role_arn": TASK_ROLE})
        self.assertEqual(receipt.resource_id, TASK_DEFINITION)
        self.assertEqual(json.loads(receipt.identity)["revision"], 1)
        self.ecs_stub.assert_no_pending_responses()

    def test_task_staged_delete_recovers_inactive_then_observes_revision_gone(self):
        handler = ECSTaskDefinitionHandler()
        self.ecs_stub.add_response("describe_task_definition",
                                   {"taskDefinition": task_definition("ACTIVE")},
                                   {"taskDefinition": TASK_DEFINITION})
        self.ecs_stub.add_response("deregister_task_definition",
                                   {"taskDefinition": task_definition("INACTIVE")},
                                   {"taskDefinition": TASK_DEFINITION})
        handler.deregister(self.session, TASK_DEFINITION)
        self.ecs_stub.add_response("describe_task_definition",
                                   {"taskDefinition": task_definition("INACTIVE")},
                                   {"taskDefinition": TASK_DEFINITION})
        self.ecs_stub.add_response("delete_task_definitions", {
            "taskDefinitions": [task_definition("DELETE_IN_PROGRESS")], "failures": [],
        }, {"taskDefinitions": [TASK_DEFINITION]})
        handler.request_deletion(self.session, TASK_DEFINITION)
        self.ecs_stub.add_response("list_task_definitions", {
            "taskDefinitionArns": [TASK_DEFINITION],
        }, {"familyPrefix": "aws-resource-task", "status": "ACTIVE"})
        self.assertFalse(handler.deletion_observation(self.session, TASK_DEFINITION))
        for status in ("ACTIVE", "INACTIVE", "DELETE_IN_PROGRESS"):
            self.ecs_stub.add_response("list_task_definitions", {
                "taskDefinitionArns": [],
            }, {"familyPrefix": "aws-resource-task", "status": status})
        self.assertTrue(handler.deletion_observation(self.session, TASK_DEFINITION))
        self.ecs_stub.assert_no_pending_responses()

    def test_task_delete_request_failure_is_not_acknowledged(self):
        handler = ECSTaskDefinitionHandler()
        self.ecs_stub.add_response("describe_task_definition",
                                   {"taskDefinition": task_definition("INACTIVE")},
                                   {"taskDefinition": TASK_DEFINITION})
        self.ecs_stub.add_response("delete_task_definitions", {
            "taskDefinitions": [],
            "failures": [{"arn": TASK_DEFINITION, "reason": "TASK_DEFINITION_IN_USE"}],
        }, {"taskDefinitions": [TASK_DEFINITION]})
        with self.assertRaisesRegex(ValueError, "TASK_DEFINITION_IN_USE"):
            handler.request_deletion(self.session, TASK_DEFINITION)
        self.ecs_stub.assert_no_pending_responses()

    def test_task_deletion_observation_does_not_use_describe_exception_as_absence(self):
        handler = ECSTaskDefinitionHandler()
        self.ecs_stub.add_response("list_task_definitions", {
            "taskDefinitionArns": [TASK_DEFINITION],
        }, {"familyPrefix": "aws-resource-task", "status": "ACTIVE"})
        self.assertFalse(handler.deletion_observation(self.session, TASK_DEFINITION))
        for status in ("ACTIVE", "INACTIVE", "DELETE_IN_PROGRESS"):
            self.ecs_stub.add_response("list_task_definitions", {
                "taskDefinitionArns": [],
            }, {"familyPrefix": "aws-resource-task", "status": status})
        self.assertTrue(handler.deletion_observation(self.session, TASK_DEFINITION))
        self.ecs_stub.assert_no_pending_responses()

    def test_inactive_revision_can_resume_permanent_delete_via_exact_listing(self):
        handler = ECSTaskDefinitionHandler()
        identity = json.dumps({
            "arn": TASK_DEFINITION, "family": "aws-resource-task", "revision": 1,
            "image_uri": IMAGE, "execution_role_arn": EXECUTION_ROLE, "task_role_arn": TASK_ROLE,
        })
        for _ in range(2):
            self.ecs_stub.add_client_error("describe_task_definition",
                                           service_error_code="ClientException",
                                           expected_params={"taskDefinition": TASK_DEFINITION})
            self.ecs_stub.add_response("list_task_definitions", {
                "taskDefinitionArns": [],
            }, {"familyPrefix": "aws-resource-task", "status": "DELETE_IN_PROGRESS"})
            self.ecs_stub.add_response("list_task_definitions", {
                "taskDefinitionArns": [TASK_DEFINITION],
            }, {"familyPrefix": "aws-resource-task", "status": "INACTIVE"})
        self.assertTrue(handler.matches_deletion_identity(self.session, TASK_DEFINITION, identity))
        self.ecs_stub.add_response("delete_task_definitions", {
            "taskDefinitions": [task_definition("DELETE_IN_PROGRESS")], "failures": [],
        }, {"taskDefinitions": [TASK_DEFINITION]})
        handler.request_deletion(self.session, TASK_DEFINITION)
        self.ecs_stub.assert_no_pending_responses()

    def test_execution_policy_rejects_wildcards_unrelated_and_conditional_required_allow(self):
        good = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
            {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
             "Resource": REPOSITORY_ARN},
            {"Effect": "Deny", "Action": "*", "Resource": "*"},
        ]}
        _validate_execution_policy(good, REPOSITORY_ARN)
        bad_docs = [
            {**good, "Statement": [*good["Statement"][:2],
                                   {"Effect": "Allow", "Action": "*", "Resource": "*"}]},
            {**good, "Statement": [*good["Statement"][:2],
                                   {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]},
            {"Statement": [
                {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
                {"Effect": "Allow", "Action": "ecr:BatchGetImage", "Resource": REPOSITORY_ARN,
                 "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}},
                {"Effect": "Allow", "Action": "ecr:GetDownloadUrlForLayer",
                 "Resource": REPOSITORY_ARN},
            ]},
            {"Statement": [{"Effect": "Allow", "NotAction": "ecr:*", "Resource": "*"}]},
        ]
        for document in bad_docs:
            with self.subTest(document=document), self.assertRaises(ValueError):
                _validate_execution_policy(document, REPOSITORY_ARN)

    def test_verify_prerequisites_reads_roles_policies_and_exact_ecr_digest(self):
        iam = self.session.clients["iam"]
        stub = Stubber(iam)
        stub.activate()
        self.addCleanup(stub.deactivate)
        trust = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]}
        policy_arn = f"arn:aws:iam::{ACCOUNT}:policy/aws-resource-ecs-execution"
        image_policy = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
            {"Effect": "Allow", "Action": [
                "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                "ecr:BatchCheckLayerAvailability",
            ], "Resource": REPOSITORY_ARN},
        ]}
        for role_arn, role_name, attached in (
                (EXECUTION_ROLE, "aws-resource-ecs-execution", True),
                (TASK_ROLE, "aws-resource-ecs-task", False)):
            stub.add_response("get_role", {"Role": {
                "Path": "/", "RoleName": role_name, "RoleId": f"ROLE{role_name}",
                "Arn": role_arn, "CreateDate": CREATED,
                "AssumeRolePolicyDocument": json.dumps(trust),
            }}, {"RoleName": role_name})
            if attached:
                stub.add_response("list_attached_role_policies", {
                    "AttachedPolicies": [], "IsTruncated": True, "Marker": "next-page",
                }, {"RoleName": role_name})
                stub.add_response("list_attached_role_policies", {
                    "AttachedPolicies": [{"PolicyName": "execution", "PolicyArn": policy_arn}],
                }, {"RoleName": role_name, "Marker": "next-page"})
            else:
                stub.add_response("list_attached_role_policies", {
                    "AttachedPolicies": [],
                }, {"RoleName": role_name})
            stub.add_response("list_role_policies", {"PolicyNames": []}, {"RoleName": role_name})
            if attached:
                stub.add_response("get_policy", {"Policy": {
                    "Arn": policy_arn, "DefaultVersionId": "v1",
                }}, {"PolicyArn": policy_arn})
                stub.add_response("get_policy_version", {"PolicyVersion": {
                    "VersionId": "v1", "IsDefaultVersion": True,
                    "Document": json.dumps(image_policy),
                }}, {"PolicyArn": policy_arn, "VersionId": "v1"})
        ecr_stub = Stubber(self.session.clients["ecr"])
        ecr_stub.activate()
        self.addCleanup(ecr_stub.deactivate)
        ecr_stub.add_response("describe_images", {
            "imageDetails": [{
                "registryId": ACCOUNT, "repositoryName": "aws-resource/validation",
                "imageDigest": "sha256:" + "a" * 64,
            }],
        }, {
            "registryId": ACCOUNT, "repositoryName": "aws-resource/validation",
            "imageIds": [{"imageDigest": "sha256:" + "a" * 64}],
        })
        ECSTaskDefinitionHandler.verify_prerequisites(self.session, {
            "image": IMAGE, "execution_role_arn": EXECUTION_ROLE, "task_role_arn": TASK_ROLE,
        })
        stub.assert_no_pending_responses()
        ecr_stub.assert_no_pending_responses()

    def test_service_zero_task_create_uses_exact_network_and_create_response_identity(self):
        handler = ECSServiceHandler()
        dependencies = {
            "vpc": Dependency("vpc", VPC),
            "subnet-a": Dependency("subnet", SUBNETS[0]),
            "subnet-b": Dependency("subnet", SUBNETS[1]),
            "sg": Dependency("security-group", SECURITY_GROUP),
            "cluster": Dependency("ecs-cluster", CLUSTER),
            "task": Dependency("ecs-task-definition", TASK_DEFINITION),
        }
        network = {"awsvpcConfiguration": {
            "subnets": SUBNETS, "securityGroups": [SECURITY_GROUP], "assignPublicIp": "DISABLED",
        }}
        self.ecs_stub.add_response("create_service", {
            "service": {**service(), "platformVersion": "1.4.0"},
            "ResponseMetadata": {"RequestId": "create-service-1"},
        }, {
            "cluster": CLUSTER, "serviceName": "aws-resource-service",
            "taskDefinition": TASK_DEFINITION, "desiredCount": 0,
            "clientToken": "aws-resource-service", "launchType": "FARGATE",
            "platformVersion": "LATEST", "schedulingStrategy": "REPLICA",
            "networkConfiguration": network, "enableECSManagedTags": True,
            "propagateTags": "TASK_DEFINITION",
            "tags": [
                {"key": "managed-by", "value": "aws-resource-tool"},
                {"key": "name", "value": "aws-resource-service"},
            ],
        })
        receipt = handler.create_configured(self.session, "aws-resource-service", {
            "managed-by": "aws-resource-tool",
        }, dependencies, {})
        identity = json.loads(receipt.identity)
        self.assertEqual(receipt.resource_id, SERVICE)
        self.assertEqual(identity["created_at"], CREATED.isoformat())
        self.assertEqual(identity["request_id"], "create-service-1")
        self.assertEqual(identity["platform_version"], "1.4.0")
        self.assertTrue(handler._matches_service_config(
            {**service(), "platformVersion": "1.4.0"}, identity, False))
        self.assertFalse(handler._matches_service_config(
            {**service(), "platformVersion": "1.5.0"}, identity, False))
        self.ecs_stub.assert_no_pending_responses()

    def test_service_positive_desired_count_and_incomplete_dependencies_are_rejected(self):
        handler = ECSServiceHandler()
        with self.assertRaisesRegex(ValueError, "Positive ECS desired counts"):
            handler.validate_config({"desired_count": 1})
        with self.assertRaisesRegex(ValueError, "requires its tracked private network"):
            handler.validate_plan_dependencies(["ecs-cluster", "ecs-task-definition"])
        with self.assertRaisesRegex(ValueError, "clientToken=name"):
            handler.create_configured(self.session, "aws-resource-" + "a" * 36, {}, {}, {})
        with self.assertRaisesRegex(ValueError, "two distinct"):
            handler.create_configured(self.session, "service", {}, {
                "vpc": Dependency("vpc", VPC),
                "one": Dependency("subnet", SUBNETS[0]),
                "two": Dependency("subnet", SUBNETS[0]),
                "sg": Dependency("security-group", SECURITY_GROUP),
                "cluster": Dependency("ecs-cluster", CLUSTER),
                "task": Dependency("ecs-task-definition", TASK_DEFINITION),
            }, {})
        self.ecs_stub.assert_no_pending_responses()

    def test_service_drain_is_not_absence_and_checkpoint_tracks_observed_tasks_and_enis(self):
        handler = ECSServiceHandler()
        identity = json.dumps({
            "arn": SERVICE, "cluster": CLUSTER, "task_definition": TASK_DEFINITION,
            "service_name": "aws-resource-service", "created_at": CREATED.isoformat(),
            "request_id": "create-service-1",
            "network": {"subnets": SUBNETS, "securityGroups": [SECURITY_GROUP],
                        "assignPublicIp": "DISABLED"},
        })
        for status, expected in (("DRAINING", False), ("INACTIVE", True)):
            self.ecs_stub.add_response("describe_services", {
                "services": [service(status)], "failures": [],
            }, {"cluster": CLUSTER, "services": [SERVICE]})
            for desired in ("RUNNING", "PENDING", "STOPPED"):
                self.ecs_stub.add_response("list_tasks", {"taskArns": []}, {
                    "cluster": CLUSTER, "desiredStatus": desired,
                    "serviceName": "aws-resource-service",
                })
            observed = []
            self.assertEqual(handler.deletion_observation(
                self.session, SERVICE, identity, checkpoint=observed.append), expected)
            self.assertEqual(observed[-1], {"tasks": [], "network_interfaces": []})
        self.ecs_stub.assert_no_pending_responses()

    def test_service_stopped_task_eni_must_be_missing_before_absence(self):
        handler = ECSServiceHandler()
        identity = json.dumps({
            "arn": SERVICE, "cluster": CLUSTER, "task_definition": TASK_DEFINITION,
            "service_name": "aws-resource-service", "created_at": CREATED.isoformat(),
            "request_id": "create-service-1",
            "network": {"subnets": SUBNETS, "securityGroups": [SECURITY_GROUP],
                        "assignPublicIp": "DISABLED"},
        })
        ec2_stub = Stubber(self.session.clients["ec2"])
        ec2_stub.activate()
        self.addCleanup(ec2_stub.deactivate)
        eni = "eni-0123456789abcdef0"
        task_arn = f"arn:aws:ecs:{REGION}:{ACCOUNT}:task/aws-resource-cluster/{'b' * 32}"
        task = {
            "taskArn": task_arn, "clusterArn": CLUSTER, "group": "service:aws-resource-service",
            "lastStatus": "STOPPED", "desiredStatus": "STOPPED",
            "attachments": [{
                "type": "ElasticNetworkInterface",
                "details": [{"name": "networkInterfaceId", "value": eni}],
            }],
        }

        def add_observation(eni_present):
            self.ecs_stub.add_response("describe_services", {
                "services": [service("INACTIVE")], "failures": [],
            }, {"cluster": CLUSTER, "services": [SERVICE]})
            for desired in ("RUNNING", "PENDING"):
                self.ecs_stub.add_response("list_tasks", {"taskArns": []}, {
                    "cluster": CLUSTER, "desiredStatus": desired,
                    "serviceName": "aws-resource-service",
                })
            self.ecs_stub.add_response("list_tasks", {"taskArns": [task_arn]}, {
                "cluster": CLUSTER, "desiredStatus": "STOPPED",
                "serviceName": "aws-resource-service",
            })
            self.ecs_stub.add_response("describe_tasks", {
                "tasks": [task], "failures": [],
            }, {"cluster": CLUSTER, "tasks": [task_arn]})
            if eni_present:
                ec2_stub.add_response("describe_network_interfaces", {
                    "NetworkInterfaces": [{"NetworkInterfaceId": eni}],
                }, {"NetworkInterfaceIds": [eni]})
            else:
                ec2_stub.add_client_error("describe_network_interfaces",
                                          service_error_code="InvalidNetworkInterfaceID.NotFound",
                                          service_message=f"Network interface {eni} not found",
                                          expected_params={"NetworkInterfaceIds": [eni]})

        add_observation(True)
        checkpoints = []
        self.assertFalse(handler.deletion_observation(
            self.session, SERVICE, identity, checkpoint=checkpoints.append))
        self.assertEqual(checkpoints[-1]["tasks"], [{
            "task_arn": task_arn, "network_interface_ids": [eni],
            "service_name": "aws-resource-service",
        }])
        add_observation(False)
        self.assertTrue(handler.deletion_observation(
            self.session, SERVICE, identity, checkpoint=checkpoints.append))
        self.assertEqual(checkpoints[-1]["network_interfaces"], [eni])
        self.ecs_stub.assert_no_pending_responses()
        ec2_stub.assert_no_pending_responses()

    def test_service_rechecks_checkpointed_eni_after_task_disappears(self):
        handler = ECSServiceHandler()
        identity = json.dumps({
            "arn": SERVICE, "cluster": CLUSTER, "task_definition": TASK_DEFINITION,
            "service_name": "aws-resource-service", "created_at": CREATED.isoformat(),
            "request_id": "create-service-1",
            "network": {"subnets": SUBNETS, "securityGroups": [SECURITY_GROUP],
                        "assignPublicIp": "DISABLED"},
        })
        ec2_stub = Stubber(self.session.clients["ec2"])
        ec2_stub.activate()
        self.addCleanup(ec2_stub.deactivate)
        task_arn = f"arn:aws:ecs:{REGION}:{ACCOUNT}:task/aws-resource-cluster/{'c' * 32}"
        eni = "eni-0123456789abcdef0"
        previous = {
            "tasks": [{
                "task_arn": task_arn, "network_interface_ids": [eni],
                "service_name": "aws-resource-service",
            }],
            "network_interfaces": [eni],
        }

        def add_no_tasks():
            self.ecs_stub.add_response("describe_services", {
                "services": [service("INACTIVE")], "failures": [],
            }, {"cluster": CLUSTER, "services": [SERVICE]})
            for desired in ("RUNNING", "PENDING", "STOPPED"):
                self.ecs_stub.add_response("list_tasks", {"taskArns": []}, {
                    "cluster": CLUSTER, "desiredStatus": desired,
                    "serviceName": "aws-resource-service",
                })

        add_no_tasks()
        ec2_stub.add_response("describe_network_interfaces", {
            "NetworkInterfaces": [{"NetworkInterfaceId": eni}],
        }, {"NetworkInterfaceIds": [eni]})
        self.assertFalse(handler.deletion_observation(
            self.session, SERVICE, identity, observed_dependencies=previous))
        add_no_tasks()
        ec2_stub.add_client_error("describe_network_interfaces",
                                  service_error_code="InvalidNetworkInterfaceID.NotFound",
                                  service_message=f"Network interface {eni} not found",
                                  expected_params={"NetworkInterfaceIds": [eni]})
        checkpoints = []
        self.assertTrue(handler.deletion_observation(
            self.session, SERVICE, identity, checkpoint=checkpoints.append,
            observed_dependencies=previous))
        self.assertEqual(checkpoints[0], previous)
        self.ecs_stub.assert_no_pending_responses()
        ec2_stub.assert_no_pending_responses()

    def test_service_checkpoints_known_enis_before_an_access_error(self):
        identity = json.dumps({
            "arn": SERVICE, "cluster": CLUSTER, "task_definition": TASK_DEFINITION,
            "service_name": "aws-resource-service", "created_at": CREATED.isoformat(),
            "request_id": "create-service-1",
            "network": {"subnets": SUBNETS, "securityGroups": [SECURITY_GROUP], "assignPublicIp": "DISABLED"},
        })
        task_arn = f"arn:aws:ecs:{REGION}:{ACCOUNT}:task/aws-resource-cluster/{'c' * 32}"
        eni = "eni-0123456789abcdef0"
        previous = {"tasks": [{"task_arn": task_arn, "network_interface_ids": [eni],
                               "service_name": "aws-resource-service"}], "network_interfaces": [eni]}
        self.ecs_stub.add_response("describe_services", {
            "services": [service("INACTIVE")], "failures": [],
        }, {"cluster": CLUSTER, "services": [SERVICE]})
        for desired in ("RUNNING", "PENDING", "STOPPED"):
            self.ecs_stub.add_response("list_tasks", {"taskArns": []}, {
                "cluster": CLUSTER, "desiredStatus": desired, "serviceName": "aws-resource-service",
            })
        from botocore.exceptions import ClientError
        checkpoints = []
        with Stubber(self.session.clients["ec2"]) as stub:
            stub.add_client_error("describe_network_interfaces", service_error_code="AccessDenied",
                                  expected_params={"NetworkInterfaceIds": [eni]})
            with self.assertRaises(ClientError):
                ECSServiceHandler().deletion_observation(
                    self.session, SERVICE, identity, checkpoint=checkpoints.append, observed_dependencies=previous)
            self.assertEqual(checkpoints, [previous])
            stub.assert_no_pending_responses()
        self.ecs_stub.assert_no_pending_responses()

    def test_stopping_task_is_not_absent_even_without_an_eni(self):
        from aws_cli.handlers.ecs import _task_eni_ids
        task_arn = f"arn:aws:ecs:{REGION}:{ACCOUNT}:task/aws-resource-cluster/{'b' * 32}"
        self.ecs_stub.add_response("describe_tasks", {
            "tasks": [{"taskArn": task_arn, "clusterArn": CLUSTER, "group": "service:aws-resource-service",
                       "lastStatus": "STOPPING", "desiredStatus": "STOPPED", "attachments": []}],
            "failures": [],
        }, {"cluster": CLUSTER, "tasks": [task_arn]})
        clear, _ = _task_eni_ids(self.session, self.session.clients["ecs"], CLUSTER,
                                 [task_arn], "aws-resource-service")
        self.assertFalse(clear)
        self.ecs_stub.assert_no_pending_responses()

    def test_tag_changes_preserve_key_case_and_are_verified_by_readback(self):
        handler = ECSClusterHandler()
        cluster = {
            "clusterArn": CLUSTER, "status": "ACTIVE",
            "registeredContainerInstancesCount": 0, "runningTasksCount": 0,
            "pendingTasksCount": 0, "capacityProviders": [],
            "defaultCapacityProviderStrategy": [],
        }
        self.ecs_stub.add_response("describe_clusters", {
            "clusters": [cluster], "failures": [],
        }, {"clusters": [CLUSTER]})
        self.ecs_stub.add_response("list_tags_for_resource", {"tags": []}, {"resourceArn": CLUSTER})
        self.ecs_stub.add_response("tag_resource", {}, {
            "resourceArn": CLUSTER, "tags": [{"key": "Purpose", "value": "validation"}],
        })
        self.ecs_stub.add_response("list_tags_for_resource", {
            "tags": [{"key": "Purpose", "value": "validation"}],
        }, {"resourceArn": CLUSTER})
        handler.update_tags(self.session, CLUSTER, {"Purpose": "validation"})
        self.ecs_stub.add_response("describe_clusters", {
            "clusters": [cluster], "failures": [],
        }, {"clusters": [CLUSTER]})
        self.ecs_stub.add_response("list_tags_for_resource", {
            "tags": [{"key": "Purpose", "value": "validation"}],
        }, {"resourceArn": CLUSTER})
        self.ecs_stub.add_response("untag_resource", {}, {
            "resourceArn": CLUSTER, "tagKeys": ["Purpose"],
        })
        self.ecs_stub.add_response("list_tags_for_resource", {"tags": []}, {"resourceArn": CLUSTER})
        handler.update_tags(self.session, CLUSTER, {"Purpose": None})
        self.ecs_stub.assert_no_pending_responses()


if __name__ == "__main__":
    unittest.main()
