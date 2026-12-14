"""Restricted Lambda function lifecycle for operator-supplied ZIP packages."""

import base64
import hashlib
import io
import json
import re
import uuid
import zipfile
from pathlib import Path

from botocore.config import Config
from botocore.exceptions import ClientError
from botocore.session import get_session

from .ecs import _paged_items, _parse_document, _strings
from ..models import CreatedResource
from ..safety import EXPECTED_ACCOUNT

_RETRIES = Config(retries={"total_max_attempts": 1})
_READ_RETRIES = Config(retries={"mode": "standard", "total_max_attempts": 4})
_MAX_ZIP = 50 * 1024 * 1024


def hello_world_package():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", "def handler(event, context):\n    return 'Hello from Lambda'\n")
    return stream.getvalue()


def validate_config(config):
    required = {"package_path", "runtime", "handler", "role_arn",
                "accept_identity_risks", "accept_cleanup_risks", "approved_package"}
    if not isinstance(config, dict) or set(config) != required or any(
            config.get(key) is not True for key in
            ("accept_identity_risks", "accept_cleanup_risks", "approved_package")):
        raise ValueError("Lambda requires an approved package and both risk approvals.")
    if not isinstance(config["package_path"], str) or not config["package_path"]:
        raise ValueError("Specify an operator-supplied Lambda ZIP package.")
    runtimes = get_session().get_service_model("lambda").shape_for("Runtime").enum
    if not isinstance(config["runtime"], str) or config["runtime"] not in runtimes:
        raise ValueError("Specify an SDK-supported Lambda runtime.")
    if not isinstance(config["handler"], str) or not re.fullmatch(
            r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", config["handler"]):
        raise ValueError("Specify a valid Lambda handler.")
    role_name(config["role_arn"])


def role_name(arn):
    match = re.fullmatch(
        rf"arn:aws:iam::{EXPECTED_ACCOUNT}:role/(?:[A-Za-z0-9+=,.@_-]+/)*"
        r"([A-Za-z0-9+=,.@_-]{1,64})", arn if isinstance(arn, str) else "")
    if not match:
        raise ValueError("Specify an existing execution role ARN in the allowed account.")
    return match.group(1)


def package_bytes(path):
    package = Path(path)
    if not package.is_file() or package.stat().st_size > _MAX_ZIP:
        raise ValueError("Lambda package must be an existing ZIP no larger than 50 MiB.")
    data = package.read_bytes()
    if not data or len(data) > _MAX_ZIP:
        raise ValueError("Lambda package is empty or too large.")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            if not any(not entry.is_dir() for entry in archive.infolist()):
                raise ValueError("Lambda ZIP must contain a file.")
    except zipfile.BadZipFile as exc:
        raise ValueError("Lambda package is not a valid ZIP.") from exc
    return data


def verify_role(session, arn):
    name = role_name(arn)
    iam = session.client("iam", config=_READ_RETRIES)
    role = iam.get_role(RoleName=name).get("Role")
    if not isinstance(role, dict) or role.get("Arn") != arn or role.get("RoleName") != name or \
            not isinstance(role.get("RoleId"), str) or not role["RoleId"]:
        raise ValueError("The exact Lambda execution role could not be verified.")
    policy = _parse_document(role.get("AssumeRolePolicyDocument"))
    statements = policy["Statement"]
    if any(not isinstance(s, dict) or set(s) - {"Sid", "Effect", "Action", "Principal"} or
           s.get("Effect") != "Allow" or
           _strings(s.get("Action"), "Trust actions") != {"sts:AssumeRole"} or
           not isinstance(s.get("Principal"), dict) or set(s["Principal"]) != {"Service"} or
           _strings(s["Principal"]["Service"], "Trust service") != {"lambda.amazonaws.com"}
           for s in statements):
        raise ValueError("Execution role trust must allow only Lambda to assume it.")
    if _paged_items(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name) or \
            _paged_items(iam, "list_role_policies", "PolicyNames", RoleName=name):
        raise ValueError("Execution role must have no attached or inline identity policies.")
    return role["RoleId"]


class LambdaHandler:
    @staticmethod
    def client(session):
        return session.client("lambda", config=_RETRIES)

    @staticmethod
    def validate_arn(session, arn):
        prefix = f"arn:aws:lambda:{session.region_name}:{EXPECTED_ACCOUNT}:function:aws-resource-"
        if not isinstance(arn, str) or not arn.startswith(prefix):
            raise ValueError("Lambda ARN does not match the allowed account and region.")
        name = arn[len(prefix):]
        try:
            if str(uuid.UUID(name)) != name:
                raise ValueError
        except ValueError as exc:
            raise ValueError("Invalid tool Lambda function name.") from exc
        return "aws-resource-" + name

    def create_configured(self, session, name, config, code):
        expected = f"arn:aws:lambda:{session.region_name}:{EXPECTED_ACCOUNT}:function:{name}"
        self.validate_arn(session, expected)
        client = self.client(session)
        try:
            client.get_function_configuration(FunctionName=expected)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise
        else:
            raise ValueError("Lambda function name already exists; refusing creation.")
        response = client.create_function(
            FunctionName=name, Runtime=config["runtime"], Role=config["role_arn"],
            Handler=config["handler"], Code={"ZipFile": code}, PackageType="Zip",
            Publish=False)
        arn = response.get("FunctionArn")
        request_id = response.get("ResponseMetadata", {}).get("RequestId")
        digest = base64.b64encode(hashlib.sha256(code).digest()).decode("ascii")
        expected_fields = {
            "FunctionArn": expected, "FunctionName": name, "Role": config["role_arn"],
            "Runtime": config["runtime"], "Handler": config["handler"], "CodeSha256": digest,
        }
        valid = all(response.get(k) == v for k, v in expected_fields.items()) and \
            isinstance(response.get("RevisionId"), str) and bool(response["RevisionId"]) and \
            isinstance(request_id, str) and bool(request_id)
        identity = json.dumps({**expected_fields, "RevisionId": response.get("RevisionId"),
                               "creation_state": response.get("State"),
                               "request_id": request_id}, sort_keys=True) if valid else ""
        return CreatedResource(arn if isinstance(arn, str) else "", identity)

    def configuration(self, session, resource_id):
        self.validate_arn(session, resource_id)
        return self.client(session).get_function_configuration(FunctionName=resource_id)

    @staticmethod
    def matches_configuration(resource_id, expected, actual, *, allow_pending_revision=False,
                              allow_revision_change=False):
        if not isinstance(expected, dict) or not isinstance(expected.get("request_id"), str) or \
                not expected["request_id"] or expected.get("FunctionArn") != resource_id:
            return False
        keys = ("FunctionArn", "FunctionName", "Role", "Runtime", "Handler", "CodeSha256")
        if not all(isinstance(expected.get(key), str) and expected[key] and actual.get(key) == expected[key]
                   for key in keys):
            return False
        revision = actual.get("RevisionId")
        return isinstance(expected.get("RevisionId"), str) and bool(expected["RevisionId"]) and \
            isinstance(revision, str) and bool(revision) and (
                revision == expected["RevisionId"] or
                allow_pending_revision and expected.get("creation_state") == "Pending" or
                allow_revision_change)

    def matches_identity(self, session, resource_id, identity):
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or not isinstance(expected.get("request_id"), str) or \
                not expected["request_id"] or expected.get("FunctionArn") != resource_id:
            return False
        return self.matches_configuration(resource_id, expected, self.configuration(session, resource_id))

    def read_tags(self, session, resource_id):
        self.validate_arn(session, resource_id)
        tags = self.client(session).list_tags(Resource=resource_id).get("Tags")
        if not isinstance(tags, dict) or any(
                not isinstance(k, str) or not isinstance(v, str) for k, v in tags.items()):
            raise ValueError("Lambda tag readback is malformed.")
        return tags

    def update_tags(self, session, resource_id, changes):
        self.validate_arn(session, resource_id)
        removals = sorted(key for key, value in changes.items() if value is None)
        additions = {key: value for key, value in changes.items() if value is not None}
        if removals:
            self.client(session).untag_resource(Resource=resource_id, TagKeys=removals)
        if additions:
            from ..executor import guard
            guard(session)
            self.client(session).tag_resource(Resource=resource_id, Tags=additions)

    def delete(self, session, resource_id):
        self.validate_arn(session, resource_id)
        self.client(session).delete_function(FunctionName=resource_id)

    def exists(self, session, resource_id):
        try:
            self.configuration(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                return False
            raise
        return True


class LambdaExecutionRoleHandler:
    """Dedicated, tagged Lambda execution role without identity policies."""

    @staticmethod
    def client(session):
        return session.client("iam", config=_RETRIES)

    @staticmethod
    def read_client(session):
        return session.client("iam", config=_READ_RETRIES)

    @staticmethod
    def name(resource_id):
        prefix = f"arn:aws:iam::{EXPECTED_ACCOUNT}:role/aws-resource-lambda/"
        if not isinstance(resource_id, str) or not resource_id.startswith(prefix):
            raise ValueError("Invalid managed Lambda role ARN.")
        name = resource_id[len(prefix):]
        if not name.startswith("aws-resource-lambda-"):
            raise ValueError("Invalid managed Lambda role name.")
        suffix = name[len("aws-resource-lambda-"):]
        try:
            if str(uuid.UUID(suffix)) != suffix:
                raise ValueError
        except ValueError as exc:
            raise ValueError("Invalid managed Lambda role name.") from exc
        return name

    def create(self, session, name, tags, dependencies):
        if dependencies:
            raise ValueError("Managed Lambda role cannot have dependencies.")
        expected = f"arn:aws:iam::{EXPECTED_ACCOUNT}:role/aws-resource-lambda/{name}"
        self.name(expected)
        document = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}
        result = self.client(session).create_role(
            Path="/aws-resource-lambda/", RoleName=name,
            AssumeRolePolicyDocument=json.dumps(document),
            Tags=[{"Key": k, "Value": v} for k, v in sorted(tags.items())])
        role = result.get("Role", {})
        if not isinstance(role, dict):
            raise ValueError("IAM role creation response is malformed; outcome is uncertain.")
        arn, role_id = role.get("Arn"), role.get("RoleId")
        identity = role_id if arn == expected and role.get("RoleName") == name and \
            isinstance(role_id, str) and role_id else ""
        return CreatedResource(arn if isinstance(arn, str) else "", identity)

    def matches_identity(self, session, resource_id, identity):
        name = self.name(resource_id)
        role = self.read_client(session).get_role(RoleName=name).get("Role")
        if not isinstance(role, dict) or role.get("Arn") != resource_id or \
                role.get("RoleName") != name or role.get("RoleId") != identity or not identity:
            return False
        return verify_role(session, resource_id) == identity

    def read_tags(self, session, resource_id):
        tags = _paged_items(self.read_client(session), "list_role_tags", "Tags",
                            RoleName=self.name(resource_id))
        if any(not isinstance(item, dict) or not isinstance(item.get("Key"), str) or
               not isinstance(item.get("Value"), str) for item in tags) or \
                len({item["Key"] for item in tags}) != len(tags):
            raise ValueError("IAM role tag readback is malformed.")
        return {item["Key"]: item["Value"] for item in tags}

    def update_tags(self, session, resource_id, changes):
        name = self.name(resource_id)
        removals = sorted(key for key, value in changes.items() if value is None)
        additions = [{"Key": key, "Value": value} for key, value in sorted(changes.items())
                     if value is not None]
        if removals:
            self.client(session).untag_role(RoleName=name, TagKeys=removals)
        if additions:
            from ..executor import guard
            guard(session)
            self.client(session).tag_role(RoleName=name, Tags=additions)

    def ensure_deletable(self, session, resource_id):
        name = self.name(resource_id)
        profiles = _paged_items(self.read_client(session), "list_instance_profiles_for_role",
                                "InstanceProfiles", RoleName=name)
        if profiles:
            raise ValueError("Managed Lambda role is attached to an instance profile.")

    def delete(self, session, resource_id):
        name = self.name(resource_id)
        self.ensure_deletable(session, resource_id)
        self.client(session).delete_role(RoleName=name)

    def exists(self, session, resource_id):
        try:
            self.read_client(session).get_role(RoleName=self.name(resource_id))
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                return False
            raise
        return True
