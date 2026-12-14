"""EKS control-plane evidence and prerequisite checks."""

import json
import re
from collections import Counter
from datetime import datetime

from botocore.config import Config
from botocore.exceptions import ClientError

from .ecs import _paged_items, _parse_document, _strings
from ..models import CreatedResource
from ..safety import EXPECTED_ACCOUNT

_RETRIES = Config(retries={"total_max_attempts": 1})
_SLR_NAME = "AWSServiceRoleForAmazonEKS"
_SLR_PATH = "/aws-service-role/eks.amazonaws.com/"


def _role_name(arn):
    match = re.fullmatch(
        rf"arn:aws:iam::{EXPECTED_ACCOUNT}:role/(?:[A-Za-z0-9+=,.@_-]+/)*"
        r"([A-Za-z0-9+=,.@_-]{1,64})", arn if isinstance(arn, str) else "")
    if not match:
        raise ValueError("An existing same-account EKS cluster role ARN is required.")
    return match.group(1)


def _trusts_eks(policy):
    document = _parse_document(policy)
    statements = document["Statement"]
    return bool(statements) and all(
        isinstance(statement, dict) and
        not set(statement) - {"Sid", "Effect", "Action", "Principal"} and
        statement.get("Effect") == "Allow" and
        _strings(statement.get("Action"), "Trust actions") == {"sts:AssumeRole"} and
        isinstance(statement.get("Principal"), dict) and
        set(statement["Principal"]) == {"Service"} and
        _strings(statement["Principal"]["Service"], "Trust service") == {"eks.amazonaws.com"}
        for statement in statements
    )


def verify_roles(session, role_arn):
    """Require existing roles; never create or modify an IAM principal."""
    iam = session.client("iam", config=_RETRIES)
    name = _role_name(role_arn)
    role = iam.get_role(RoleName=name).get("Role")
    if not isinstance(role, dict) or role.get("Arn") != role_arn or \
            role.get("RoleName") != name or not role.get("RoleId") or \
            not _trusts_eks(role.get("AssumeRolePolicyDocument")):
        raise ValueError("The supplied EKS cluster role and trust could not be verified.")
    policies = _paged_items(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name)
    if not any(item.get("PolicyArn") == "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
               for item in policies if isinstance(item, dict)):
        raise ValueError("The supplied role must have AmazonEKSClusterPolicy attached.")
    service = iam.get_role(RoleName=_SLR_NAME).get("Role")
    expected = f"arn:aws:iam::{EXPECTED_ACCOUNT}:role{_SLR_PATH}{_SLR_NAME}"
    if not isinstance(service, dict) or service.get("Arn") != expected or \
            service.get("RoleName") != _SLR_NAME or service.get("Path") != _SLR_PATH or \
            not service.get("RoleId") or not _trusts_eks(service.get("AssumeRolePolicyDocument")):
        raise ValueError("An existing EKS service-linked role is required.")
    service_policies = _paged_items(iam, "list_attached_role_policies", "AttachedPolicies",
                                    RoleName=_SLR_NAME)
    if not any(item.get("PolicyArn") == "arn:aws:iam::aws:policy/aws-service-role/AmazonEKSServiceRolePolicy"
               for item in service_policies if isinstance(item, dict)):
        raise ValueError("The EKS service-linked role policy could not be verified.")
    return {"role_id": role["RoleId"], "service_role_id": service["RoleId"]}


class EKSClusterHandler:
    @staticmethod
    def client(session):
        return session.client("eks", config=_RETRIES)

    @staticmethod
    def name(session, arn):
        match = re.fullmatch(
            rf"arn:aws:eks:{re.escape(session.region_name)}:{EXPECTED_ACCOUNT}:"
            r"cluster/(aws-resource-[0-9a-f-]{36})", arn if isinstance(arn, str) else "")
        if not match:
            raise ValueError("Invalid tracked EKS cluster ARN.")
        return match.group(1)

    def create_configured(self, session, name, tags, dependencies, config, token):
        if Counter(dep.kind for dep in dependencies.values()) != Counter(
                ("vpc", "subnet", "subnet", "security-group")):
            raise ValueError("EKS requires one dedicated VPC, two subnets and a security group.")
        arn = f"arn:aws:eks:{session.region_name}:{EXPECTED_ACCOUNT}:cluster/{name}"
        self.name(session, arn)
        subnets = sorted(dep.resource_id for dep in dependencies.values() if dep.kind == "subnet")
        groups = [dep.resource_id for dep in dependencies.values() if dep.kind == "security-group"]
        vpc = next(dep.resource_id for dep in dependencies.values() if dep.kind == "vpc")
        if len(set(subnets)) != 2 or not all(subnets) or not vpc or len(groups) != 1 or not groups[0]:
            raise ValueError("EKS network dependencies are invalid.")
        response = self.client(session).create_cluster(
            name=name, roleArn=config["role_arn"], clientRequestToken=token, tags=tags,
            resourcesVpcConfig={"subnetIds": subnets, "securityGroupIds": groups,
                                "endpointPublicAccess": False, "endpointPrivateAccess": True},
            bootstrapSelfManagedAddons=False)
        cluster = response.get("cluster")
        request = response.get("ResponseMetadata", {}).get("RequestId")
        resource_id = cluster.get("arn") if isinstance(cluster, dict) else None
        if not isinstance(resource_id, str) or not resource_id:
            raise ValueError("EKS returned no ARN; creation outcome remains uncertain.")
        created = cluster.get("createdAt")
        if resource_id != arn or cluster.get("name") != name or \
                cluster.get("clientRequestToken", token) != token or not isinstance(created, datetime) or \
                not isinstance(request, str) or not request:
            return CreatedResource(resource_id, "")
        return CreatedResource(resource_id, json.dumps({
            "arn": arn, "name": name, "created_at": created.isoformat(), "token": token,
            "request_id": request, "role_arn": config["role_arn"], "vpc": vpc,
            "subnets": subnets, "groups": groups,
        }, sort_keys=True))

    def describe(self, session, resource_id):
        name = self.name(session, resource_id)
        try:
            response = self.client(session).describe_cluster(name=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                return None
            raise
        cluster = response.get("cluster")
        if not isinstance(cluster, dict) or cluster.get("arn") != resource_id or cluster.get("name") != name:
            raise ValueError("EKS cluster description is invalid.")
        return cluster

    def matches_identity(self, session, resource_id, identity):
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        cluster = self.describe(session, resource_id)
        if not isinstance(expected, dict) or cluster is None:
            return False
        created = cluster.get("createdAt")
        try:
            expected_created = datetime.fromisoformat(expected["created_at"])
        except (KeyError, TypeError, ValueError):
            return False
        network = cluster.get("resourcesVpcConfig")
        return expected.get("arn") == resource_id and expected.get("name") == self.name(session, resource_id) and \
            isinstance(expected.get("request_id"), str) and bool(expected["request_id"]) and \
            isinstance(expected.get("token"), str) and bool(expected["token"]) and \
            isinstance(created, datetime) and created.utcoffset() is not None and \
            expected_created.utcoffset() is not None and created == expected_created and \
            cluster.get("clientRequestToken", expected.get("token")) == expected.get("token") and \
            cluster.get("roleArn") == expected.get("role_arn") and \
            cluster.get("status") == "ACTIVE" and isinstance(network, dict) and \
            network.get("vpcId") == expected.get("vpc") and \
            sorted(network.get("subnetIds", [])) == expected.get("subnets") and \
            sorted(network.get("securityGroupIds", [])) == expected.get("groups") and \
            network.get("endpointPrivateAccess") is True and network.get("endpointPublicAccess") is False

    def read_tags(self, session, resource_id):
        self.name(session, resource_id)
        tags = self.client(session).list_tags_for_resource(resourceArn=resource_id).get("tags")
        if not isinstance(tags, dict) or any(
                not isinstance(k, str) or not isinstance(v, str) for k, v in tags.items()):
            raise ValueError("EKS tag readback is malformed.")
        return tags

    def update_tags(self, session, resource_id, changes):
        self.name(session, resource_id)
        additions = {key: value for key, value in changes.items() if value is not None}
        removals = [key for key, value in changes.items() if value is None]
        if removals:
            self.client(session).untag_resource(resourceArn=resource_id, tagKeys=removals)
        if additions:
            from ..executor import guard
            guard(session)
            self.client(session).tag_resource(resourceArn=resource_id, tags=additions)

    def exists(self, session, resource_id):
        return self.describe(session, resource_id) is not None

    def delete(self, session, resource_id):
        self.client(session).delete_cluster(name=self.name(session, resource_id))
