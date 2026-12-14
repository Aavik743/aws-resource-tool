"""Offline tests for Lambda package, ownership and lifecycle safeguards."""

import base64
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError
from botocore.session import get_session
from botocore.validate import validate_parameters

from aws_cli import executor, lambda_executor, manifests
from aws_cli.handlers.lambda_function import LambdaExecutionRoleHandler, LambdaHandler, package_bytes, verify_role
from aws_cli.models import CreateSpec

ACCOUNT = "325880643273"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/lambda-test"


def error(code, operation):
    return ClientError({"Error": {"Code": code}}, operation)


class RawResponse:
    def __init__(self, data):
        self.data = data

    def stream(self, amt=None, decode_content=False):
        yield self.data


def iam_response(status, code=None):
    if code:
        body = (f"<ErrorResponse><Error><Code>{code}</Code><Message>test</Message>"
                "</Error><RequestId>test</RequestId></ErrorResponse>").encode()
    else:
        body = (b"<ListRoleTagsResponse><ListRoleTagsResult><Tags></Tags>"
                b"<IsTruncated>false</IsTruncated></ListRoleTagsResult>"
                b"<ResponseMetadata><RequestId>test</RequestId></ResponseMetadata></ListRoleTagsResponse>")
    return AWSResponse("https://iam.amazonaws.com", status, {}, RawResponse(body))


class IAMReadRetryTests(unittest.TestCase):
    class Session:
        def client(self, name, config):
            return get_session().create_client(name, region_name="us-east-1",
                                               aws_access_key_id="test", aws_secret_access_key="test",
                                               config=config)

    def setUp(self):
        self.handler = LambdaExecutionRoleHandler()
        self.session = self.Session()
        self.arn = f"arn:aws:iam::{ACCOUNT}:role/aws-resource-lambda/aws-resource-lambda-{uuid.uuid4()}"

    def test_role_tag_read_retries_throttling_and_stops_at_limit(self):
        with patch("botocore.endpoint.Endpoint._send", side_effect=[
                iam_response(400, "Throttling"), iam_response(200)]) as send, \
                patch("botocore.endpoint.time.sleep"):
            self.assertEqual({}, self.handler.read_tags(self.session, self.arn))
            self.assertEqual(2, send.call_count)
        with patch("botocore.endpoint.Endpoint._send",
                   side_effect=[iam_response(400, "Throttling") for _ in range(4)]) as send, \
                patch("botocore.endpoint.time.sleep"):
            with self.assertRaises(ClientError):
                self.handler.read_tags(self.session, self.arn)
            self.assertEqual(4, send.call_count)

    def test_access_denied_and_mutation_are_not_retried(self):
        with patch("botocore.endpoint.Endpoint._send",
                   side_effect=[iam_response(403, "AccessDenied")]) as send, \
                patch("botocore.endpoint.time.sleep"):
            with self.assertRaises(ClientError):
                self.handler.read_tags(self.session, self.arn)
            self.assertEqual(1, send.call_count)
        self.assertEqual(1, self.handler.client(self.session).meta.config.retries["total_max_attempts"])


class FakeIAM:
    def __init__(self):
        self.attached = []
        self.inline = []
        self.trust = "lambda.amazonaws.com"

    def get_role(self, **_):
        return {"Role": {"Arn": ROLE, "RoleName": "lambda-test", "RoleId": "AROATEST",
                         "AssumeRolePolicyDocument": {"Statement": [{
                             "Effect": "Allow", "Principal": {"Service": self.trust},
                             "Action": "sts:AssumeRole"}]}}}

    def list_attached_role_policies(self, **_):
        return {"AttachedPolicies": self.attached, "IsTruncated": False}

    def list_role_policies(self, **_):
        return {"PolicyNames": self.inline, "IsTruncated": False}


class FakeLambda:
    def __init__(self):
        self.functions = {}
        self.tags = {}
        self.calls = []
        self.tag_hook = None
        self.fail_create = False
        self.fail_delete = False
        self.mismatch = False

    def get_function_configuration(self, FunctionName):
        if FunctionName not in self.functions:
            raise error("ResourceNotFoundException", "GetFunctionConfiguration")
        return self.functions[FunctionName].copy()

    def create_function(self, **params):
        self.calls.append(("create", params))
        if self.fail_create:
            raise TimeoutError("unknown create")
        arn = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:{params['FunctionName']}"
        value = {"FunctionName": params["FunctionName"], "FunctionArn": arn,
                 "Role": params["Role"], "Runtime": params["Runtime"],
                 "Handler": params["Handler"], "RevisionId": "revision-1", "State": "Active",
                 "CodeSha256": base64.b64encode(hashlib.sha256(params["Code"]["ZipFile"]).digest()).decode()}
        self.functions[arn] = value.copy()
        self.tags[arn] = {}
        if self.mismatch:
            value["Role"] = "unexpected"
        return {**value, "ResponseMetadata": {"RequestId": "request-1"}}

    def list_tags(self, Resource):
        return {"Tags": self.tags[Resource].copy()}

    def tag_resource(self, Resource, Tags):
        if self.tag_hook:
            self.tag_hook()
        self.calls.append(("tag", Resource))
        self.tags[Resource].update(Tags)

    def untag_resource(self, Resource, TagKeys):
        for key in TagKeys:
            self.tags[Resource].pop(key, None)

    def delete_function(self, FunctionName):
        self.calls.append(("delete", FunctionName))
        if self.fail_delete:
            raise TimeoutError("unknown delete")
        del self.functions[FunctionName]


class ManagedIAM:
    def __init__(self):
        self.roles = {}
        self.events = []
        self.profiles = []
        self.fail_create = False
        self.fail_delete = False
        self.mismatch = False

    def create_role(self, **params):
        self.events.append(("create", params))
        if self.fail_create:
            raise TimeoutError("unknown IAM role create")
        name = params["RoleName"]
        role = {"RoleName": name, "Arn": f"arn:aws:iam::{ACCOUNT}:role{params['Path']}{name}",
                "RoleId": "AROATESTMANAGED",
                "AssumeRolePolicyDocument": json.loads(params["AssumeRolePolicyDocument"])}
        self.roles[name] = {"role": role.copy(), "tags": {t["Key"]: t["Value"] for t in params["Tags"]}}
        returned = role.copy()
        if self.mismatch:
            returned["RoleName"] = "different"
        return {"Role": returned}

    def get_role(self, RoleName):
        if RoleName not in self.roles:
            raise error("NoSuchEntity", "GetRole")
        return {"Role": self.roles[RoleName]["role"].copy()}

    def list_attached_role_policies(self, **_):
        return {"AttachedPolicies": [], "IsTruncated": False}

    def list_role_policies(self, **_):
        return {"PolicyNames": [], "IsTruncated": False}

    def list_role_tags(self, RoleName, **_):
        return {"Tags": [{"Key": k, "Value": v} for k, v in
                         self.roles[RoleName]["tags"].items()], "IsTruncated": False}

    def tag_role(self, RoleName, Tags):
        self.events.append(("tag", RoleName))
        self.roles[RoleName]["tags"].update({t["Key"]: t["Value"] for t in Tags})

    def untag_role(self, RoleName, TagKeys):
        for key in TagKeys:
            self.roles[RoleName]["tags"].pop(key, None)

    def list_instance_profiles_for_role(self, **_):
        return {"InstanceProfiles": self.profiles, "IsTruncated": False}

    def delete_role(self, RoleName):
        self.events.append(("delete", RoleName))
        if self.fail_delete:
            raise TimeoutError("unknown IAM role delete")
        del self.roles[RoleName]


class Session:
    region_name = "us-east-1"

    def __init__(self):
        self.iam = FakeIAM()
        self.lambdas = FakeLambda()

    def client(self, name, **_):
        return {"iam": self.iam, "lambda": self.lambdas}[name]


class LambdaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        package = self.root / "sample.zip"
        with zipfile.ZipFile(package, "w") as archive:
            archive.writestr("app.py", "def handler(event, context): return None\n")
        self.config = {"package_path": str(package), "runtime": "python3.12",
                       "handler": "app.handler", "role_arn": ROLE,
                       "accept_identity_risks": True, "accept_cleanup_risks": True,
                       "approved_package": True}
        self.session = Session()
        self.plan = [CreateSpec(str(uuid.uuid4()), "lambda")]
        self.guard = patch.object(executor, "guard", return_value={"Account": ACCOUNT, "Arn": "arn:test"})
        self.guard.start()
        self.addCleanup(self.guard.stop)

    def create(self):
        return executor.create(self.session, self.root, ["lambda"], {"purpose": "test"},
                               plan=self.plan, bundle=self.config)

    def saved(self):
        paths = list(self.root.glob("*.json"))
        self.assertEqual(1, len(paths))
        return json.loads(paths[0].read_text())

    def test_create_checkpoints_arn_before_followup_tags(self):
        def verify_checkpoint():
            saved = self.saved()["resources"][0]
            self.assertEqual("INIT_TAG_PENDING", saved["status"])
            self.assertTrue(saved["id"].startswith("arn:aws:lambda:"))
            self.assertTrue(saved["creation_identity"])
            self.assertNotIn("package_path", str(saved))

        self.session.lambdas.tag_hook = verify_checkpoint
        run = self.create()
        item = manifests.load(self.root, run)["resources"][0]
        self.assertEqual("ACTIVE", item["status"])
        self.assertEqual("test", self.session.lambdas.tags[item["id"]]["purpose"])
        params = self.session.lambdas.calls[0][1]
        validate_parameters(params, get_session().get_service_model("lambda").
                            operation_model("CreateFunction").input_shape)
        self.assertNotIn("Environment", params)
        self.assertNotIn("Tags", params)

    def test_create_checkpoints_revision_changed_after_initial_tagging(self):
        tag_resource = self.session.lambdas.tag_resource

        def tag_with_revision_change(Resource, Tags):
            tag_resource(Resource=Resource, Tags=Tags)
            self.session.lambdas.functions[Resource]["RevisionId"] = "revision-after-tags"

        with patch.object(self.session.lambdas, "tag_resource", side_effect=tag_with_revision_change):
            run = self.create()
        item = manifests.load(self.root, run)["resources"][0]
        identity = json.loads(item["creation_identity"])
        self.assertEqual("ACTIVE", item["status"])
        self.assertEqual("revision-1", identity["pre_initial_tag_revision_id"])
        self.assertEqual("revision-after-tags", identity["RevisionId"])

    def test_initial_tag_revision_reconciliation_rejects_changed_code(self):
        tag_resource = self.session.lambdas.tag_resource

        def tag_with_code_change(Resource, Tags):
            tag_resource(Resource=Resource, Tags=Tags)
            self.session.lambdas.functions[Resource].update(
                RevisionId="revision-after-tags", CodeSha256="different")

        with patch.object(self.session.lambdas, "tag_resource", side_effect=tag_with_code_change):
            with self.assertRaisesRegex(ValueError, "identity"):
                self.create()
        item = self.saved()["resources"][0]
        self.assertEqual("INIT_TAG_PENDING", item["status"])
        self.assertTrue(item["initial_tag_acknowledged"])
        self.assertEqual("revision-1", json.loads(item["creation_identity"])["RevisionId"])

    def test_recover_acknowledged_initial_tags_without_retrying_tag_request(self):
        tag_resource = self.session.lambdas.tag_resource
        list_tags = self.session.lambdas.list_tags
        reads = [0]

        def tag_with_revision_change(Resource, Tags):
            tag_resource(Resource=Resource, Tags=Tags)
            self.session.lambdas.functions[Resource]["RevisionId"] = "revision-after-tags"

        def interrupted_read(Resource):
            reads[0] += 1
            if reads[0] == 2:
                raise error("AccessDeniedException", "ListTags")
            return list_tags(Resource)

        with patch.object(self.session.lambdas, "tag_resource", side_effect=tag_with_revision_change), \
                patch.object(self.session.lambdas, "list_tags", side_effect=interrupted_read):
            with self.assertRaises(ClientError):
                self.create()
        pending = self.saved()
        self.assertTrue(pending["resources"][0]["initial_tag_acknowledged"])
        results, unresolved = executor.recover(self.session, self.root, pending["run_id"])
        self.assertFalse(unresolved)
        self.assertIn("verified active", results[0])
        item = self.saved()["resources"][0]
        self.assertEqual("revision-after-tags", json.loads(item["creation_identity"])["RevisionId"])
        self.assertEqual(1, sum(call[0] == "tag" for call in self.session.lambdas.calls))

    def test_recover_unknown_initial_tag_outcome_does_not_accept_new_revision(self):
        tag_resource = self.session.lambdas.tag_resource

        def tag_with_unknown_outcome(Resource, Tags):
            tag_resource(Resource=Resource, Tags=Tags)
            self.session.lambdas.functions[Resource]["RevisionId"] = "revision-after-tags"
            raise TimeoutError("unknown tag outcome")

        with patch.object(self.session.lambdas, "tag_resource", side_effect=tag_with_unknown_outcome):
            with self.assertRaises(TimeoutError):
                self.create()
        pending = self.saved()
        self.assertNotIn("initial_tag_acknowledged", pending["resources"][0])
        with self.assertRaisesRegex(ValueError, "identity"):
            executor.recover(self.session, self.root, pending["run_id"])
        self.assertEqual("INIT_TAG_PENDING", self.saved()["resources"][0]["status"])
        self.assertEqual(1, sum(call[0] == "tag" for call in self.session.lambdas.calls))

    def test_pending_create_accepts_active_revision_and_extra_tags(self):
        create_function = self.session.lambdas.create_function

        def create_pending(**params):
            receipt = create_function(**params)
            arn = receipt["FunctionArn"]
            receipt["State"] = "Pending"
            self.session.lambdas.functions[arn]["RevisionId"] = "revision-2"
            self.session.lambdas.tags[arn]["Owner"] = "external"
            return receipt

        def check_checkpoint():
            saved = self.saved()["resources"][0]
            identity = json.loads(saved["creation_identity"])
            self.assertEqual("revision-1", identity["create_revision_id"])
            self.assertEqual("revision-2", identity["RevisionId"])

        self.session.lambdas.tag_hook = check_checkpoint
        output = io.StringIO()
        with patch.object(self.session.lambdas, "create_function", side_effect=create_pending), \
                contextlib.redirect_stdout(output):
            run = self.create()
        item = manifests.load(self.root, run)["resources"][0]
        self.assertEqual("ACTIVE", item["status"])
        self.assertEqual("external", self.session.lambdas.tags[item["id"]]["Owner"])
        self.assertIn("Owner", output.getvalue())

    def test_changed_active_revision_without_pending_receipt_is_rejected(self):
        create_function = self.session.lambdas.create_function

        def create_changed(**params):
            receipt = create_function(**params)
            self.session.lambdas.functions[receipt["FunctionArn"]]["RevisionId"] = "revision-2"
            return receipt

        with patch.object(self.session.lambdas, "create_function", side_effect=create_changed):
            with self.assertRaisesRegex(ValueError, "identity"):
                self.create()
        self.assertEqual("UNVERIFIED", self.saved()["resources"][0]["status"])
        self.assertFalse(any(name == "tag" for name, _ in self.session.lambdas.calls))

    def test_pending_create_rejects_changed_code_and_conflicting_tag(self):
        create_function = self.session.lambdas.create_function

        def create_changed(**params):
            receipt = create_function(**params)
            receipt["State"] = "Pending"
            self.session.lambdas.functions[receipt["FunctionArn"]]["CodeSha256"] = "different"
            return receipt

        with patch.object(self.session.lambdas, "create_function", side_effect=create_changed):
            with self.assertRaisesRegex(ValueError, "identity"):
                self.create()
        self.assertFalse(any(name == "tag" for name, _ in self.session.lambdas.calls))

    def test_create_rejects_preexisting_requested_tag(self):
        create_function = self.session.lambdas.create_function

        def create_with_conflict(**params):
            receipt = create_function(**params)
            self.session.lambdas.tags[receipt["FunctionArn"]]["purpose"] = "other"
            return receipt

        with patch.object(self.session.lambdas, "create_function", side_effect=create_with_conflict):
            with self.assertRaisesRegex(ValueError, "tags"):
                self.create()
        self.assertEqual("UNVERIFIED", self.saved()["resources"][0]["status"])
        self.assertFalse(any(name == "tag" for name, _ in self.session.lambdas.calls))

    def test_role_rejects_other_principals_policies_and_permissions_errors(self):
        verify_role(self.session, ROLE)
        self.session.iam.trust = "ec2.amazonaws.com"
        with self.assertRaises(ValueError):
            verify_role(self.session, ROLE)
        self.session.iam.trust = "lambda.amazonaws.com"
        self.session.iam.inline = ["broad"]
        with self.assertRaises(ValueError):
            verify_role(self.session, ROLE)
        self.session.iam.inline = []
        with patch.object(self.session.iam, "get_role", side_effect=error("AccessDenied", "GetRole")):
            with self.assertRaises(ClientError):
                self.create()
        self.assertEqual([], self.session.lambdas.calls)

    def test_bad_zip_and_missing_approvals_fail_before_aws_create(self):
        bad = self.root / "bad.zip"
        bad.write_bytes(b"not a zip")
        with self.assertRaises(ValueError):
            package_bytes(str(bad))
        self.config["approved_package"] = False
        with self.assertRaises(ValueError):
            self.create()
        self.assertEqual([], self.session.lambdas.calls)

    def test_ambiguous_create_and_mismatched_response_are_not_adopted(self):
        self.session.lambdas.fail_create = True
        with self.assertRaises(TimeoutError):
            self.create()
        item = self.saved()["resources"][0]
        self.assertEqual("CREATING", item["status"])
        self.assertIsNone(item["id"])
        self.assertTrue(lambda_executor.recover(self.session, self.root, self.saved())[1])

    def test_mismatched_create_response_checkpoints_arn_but_blocks_tags(self):
        self.session.lambdas.mismatch = True
        with self.assertRaisesRegex(ValueError, "creation evidence"):
            self.create()
        item = self.saved()["resources"][0]
        self.assertTrue(item["id"])
        self.assertFalse(item["created"])
        self.assertEqual("UNVERIFIED", item["status"])
        self.assertEqual(["create"], [name for name, _ in self.session.lambdas.calls])

    def test_tag_identity_change_and_ambiguous_delete_fail_closed(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        item = manifest["resources"][0]
        self.session.lambdas.functions[item["id"]]["RevisionId"] = "replacement"
        with self.assertRaisesRegex(ValueError, "identity"):
            executor.change(self.session, self.root, manifest, [item], "tag", {"purpose": "new"})
        self.session.lambdas.functions[item["id"]]["RevisionId"] = "revision-1"
        self.session.lambdas.fail_delete = True
        with self.assertRaises(TimeoutError):
            executor.change(self.session, self.root, manifest, [item], "delete")
        pending = manifests.load(self.root, run)
        self.assertEqual("DELETE_PENDING", pending["resources"][0]["status"])
        self.assertTrue(lambda_executor.recover(self.session, self.root, pending)[1])
        with self.assertRaisesRegex(ValueError, "uncertain"):
            executor.change(self.session, self.root, pending, pending["resources"], "delete")
        self.assertEqual(1, sum(name == "delete" for name, _ in self.session.lambdas.calls))

    def test_update_and_acknowledged_delete_use_spaced_observations(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        item = manifest["resources"][0]
        executor.change(self.session, self.root, manifest, [item], "tag", {"purpose": "updated"})
        self.assertEqual("updated", self.session.lambdas.tags[item["id"]]["purpose"])
        clock = [datetime(2026, 12, 14, tzinfo=timezone.utc)]
        def sleep(seconds):
            clock[0] += timedelta(seconds=seconds)
        with patch.object(executor, "now", side_effect=lambda: clock[0].isoformat()), \
                patch.object(executor, "sleep", side_effect=sleep):
            executor.change(self.session, self.root, manifest, [item], "delete")
        item = manifests.load(self.root, run)["resources"][0]
        self.assertEqual("DELETION_ASSUMED", item["status"])
        self.assertEqual(3, item["absence_observations"])
        self.assertTrue(executor.asg_absence_observed(item))

    def test_tag_update_checkpoints_changed_revision(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        item = manifest["resources"][0]
        tag = self.session.lambdas.tag_resource

        def update(Resource, Tags):
            tag(Resource=Resource, Tags=Tags)
            self.session.lambdas.functions[Resource]["RevisionId"] = "revision-after-update"

        with patch.object(self.session.lambdas, "tag_resource", side_effect=update):
            executor.change(self.session, self.root, manifest, [item], "tag", {"purpose": "updated"})
        item = manifests.load(self.root, run)["resources"][0]
        identity = json.loads(item["creation_identity"])
        self.assertEqual("ACTIVE", item["status"])
        self.assertEqual("revision-1", identity["pre_tag_revision_id"])
        self.assertEqual("revision-after-update", identity["RevisionId"])
        self.assertNotIn("tag_acknowledged", item)

    def test_tag_update_rejects_changed_code_or_role(self):
        for field in ("CodeSha256", "Role"):
            with self.subTest(field=field):
                run = self.create()
                manifest = manifests.load(self.root, run)
                item = manifest["resources"][0]
                tag = self.session.lambdas.tag_resource

                def update(Resource, Tags):
                    tag(Resource=Resource, Tags=Tags)
                    self.session.lambdas.functions[Resource].update(
                        RevisionId="revision-after-update", **{field: "different"})

                with patch.object(self.session.lambdas, "tag_resource", side_effect=update):
                    with self.assertRaisesRegex(ValueError, "identity"):
                        executor.change(self.session, self.root, manifest, [item], "tag", {"purpose": "updated"})
                pending = manifests.load(self.root, run)["resources"][0]
                self.assertEqual("TAG_PENDING", pending["status"])
                self.assertEqual("revision-1", json.loads(pending["creation_identity"])["RevisionId"])

    def test_unknown_tag_outcome_does_not_accept_changed_revision(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        item = manifest["resources"][0]
        tag = self.session.lambdas.tag_resource

        def update_then_timeout(Resource, Tags):
            tag(Resource=Resource, Tags=Tags)
            self.session.lambdas.functions[Resource]["RevisionId"] = "revision-after-update"
            raise TimeoutError("unknown tag outcome")

        with patch.object(self.session.lambdas, "tag_resource", side_effect=update_then_timeout):
            with self.assertRaises(TimeoutError):
                executor.change(self.session, self.root, manifest, [item], "tag", {"purpose": "updated"})
        pending = manifests.load(self.root, run)["resources"][0]
        self.assertNotIn("tag_acknowledged", pending)
        with self.assertRaisesRegex(ValueError, "identity"):
            executor.recover(self.session, self.root, run)
        self.assertEqual(1, sum(call[0] == "tag" and call[1] == item["id"]
                                for call in self.session.lambdas.calls[2:]))

    def test_tag_failure_stays_pending_and_recovery_only_reads_back(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        item = manifest["resources"][0]
        with patch.object(self.session.lambdas, "tag_resource",
                          side_effect=error("AccessDeniedException", "TagResource")):
            with self.assertRaises(ClientError):
                executor.change(self.session, self.root, manifest, [item], "tag", {"purpose": "updated"})
        pending = manifests.load(self.root, run)
        self.assertEqual("TAG_PENDING", pending["resources"][0]["status"])
        self.assertTrue(executor.recover(self.session, self.root, run)[1])
        self.assertEqual("test", self.session.lambdas.tags[item["id"]]["purpose"])

    def test_deleted_function_is_not_recreated_when_read_is_denied(self):
        run = self.create()
        manifest = manifests.load(self.root, run)
        item = manifest["resources"][0]
        real_get = self.session.lambdas.get_function_configuration

        def get_after_delete(FunctionName):
            if ("delete", FunctionName) in self.session.lambdas.calls:
                raise error("AccessDeniedException", "GetFunctionConfiguration")
            return real_get(FunctionName)

        with patch.object(self.session.lambdas, "get_function_configuration", side_effect=get_after_delete):
            with self.assertRaises(ClientError):
                executor.change(self.session, self.root, manifest, [item], "delete")
        pending = manifests.load(self.root, run)["resources"][0]
        self.assertEqual("DELETE_PENDING", pending["status"])
        self.assertTrue(pending["delete_acknowledged"])
        self.assertNotIn("absence_observations", pending)

    def test_access_denied_is_not_absence(self):
        handler = LambdaHandler()
        arn = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:aws-resource-{uuid.uuid4()}"
        with patch.object(self.session.lambdas, "get_function_configuration",
                          side_effect=error("AccessDeniedException", "GetFunctionConfiguration")):
            with self.assertRaises(ClientError):
                handler.exists(self.session, arn)


class ManagedLambdaTests(unittest.TestCase):
    saved = LambdaTests.saved

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.session = Session()
        self.session.iam = ManagedIAM()
        self.plan = lambda_executor.managed_plan()
        self.config = {"managed_role": True, "accept_identity_risks": True,
                       "accept_cleanup_risks": True, "accept_role_risks": True}
        self.guard = patch.object(executor, "guard", return_value={"Account": ACCOUNT, "Arn": "arn:test"})
        self.guard.start()
        self.addCleanup(self.guard.stop)

    def create_managed(self):
        return executor.create(self.session, self.root, ["lambda-execution-role", "lambda"],
                               {"purpose": "test"}, plan=self.plan, bundle=self.config)

    def test_generated_bundle_checkpoints_role_before_function_and_tags(self):
        original = self.session.lambdas.create_function

        def create_function(**params):
            role, function = self.saved()["resources"]
            self.assertEqual("ACTIVE", role["status"])
            self.assertEqual("CREATING", function["status"])
            self.assertEqual(role["id"], params["Role"])
            with zipfile.ZipFile(io.BytesIO(params["Code"]["ZipFile"])) as archive:
                self.assertIn("def handler", archive.read("app.py").decode())
            return original(**params)

        with patch.object(self.session.lambdas, "create_function", side_effect=create_function):
            run = self.create_managed()
        role, function = manifests.load(self.root, run)["resources"]
        self.assertEqual("ACTIVE", function["status"])
        self.assertEqual([role["key"]], function["dependencies"])
        self.assertEqual(function["key"], role["managed_parent"])
        request = self.session.iam.events[0][1]
        validate_parameters(request, get_session().get_service_model("iam").
                            operation_model("CreateRole").input_shape)
        self.assertEqual("lambda.amazonaws.com",
                         json.loads(request["AssumeRolePolicyDocument"])["Statement"][0]["Principal"]["Service"])

    def test_role_creation_accepts_and_reports_additional_tags(self):
        create_role = self.session.iam.create_role

        def create_with_extra_tag(**params):
            receipt = create_role(**params)
            self.session.iam.roles[params["RoleName"]]["tags"]["Owner"] = "external"
            return receipt

        output = io.StringIO()
        with patch.object(self.session.iam, "create_role", side_effect=create_with_extra_tag), \
                contextlib.redirect_stdout(output):
            run = self.create_managed()
        role, parent = manifests.load(self.root, run)["resources"]
        self.assertEqual("ACTIVE", role["status"])
        self.assertEqual("ACTIVE", parent["status"])
        self.assertIn("Owner", output.getvalue())

    def test_managed_function_handles_pending_revision_and_extra_tags(self):
        create_function = self.session.lambdas.create_function

        def create_pending(**params):
            receipt = create_function(**params)
            arn = receipt["FunctionArn"]
            receipt["State"] = "Pending"
            self.session.lambdas.functions[arn]["RevisionId"] = "revision-2"
            self.session.lambdas.tags[arn]["Owner"] = "external"
            return receipt

        with patch.object(self.session.lambdas, "create_function", side_effect=create_pending):
            run = self.create_managed()
        role, parent = manifests.load(self.root, run)["resources"]
        self.assertEqual("ACTIVE", role["status"])
        self.assertEqual("ACTIVE", parent["status"])
        self.assertEqual("revision-2", json.loads(parent["creation_identity"])["RevisionId"])
        self.assertEqual("external", self.session.lambdas.tags[parent["id"]]["Owner"])

    def test_managed_initial_tagging_reconciles_changed_revision(self):
        tag_resource = self.session.lambdas.tag_resource

        def tag_with_revision_change(Resource, Tags):
            tag_resource(Resource=Resource, Tags=Tags)
            self.session.lambdas.functions[Resource]["RevisionId"] = "revision-after-tags"

        with patch.object(self.session.lambdas, "tag_resource", side_effect=tag_with_revision_change):
            run = self.create_managed()
        role, parent = manifests.load(self.root, run)["resources"]
        self.assertEqual("ACTIVE", role["status"])
        self.assertEqual("ACTIVE", parent["status"])
        self.assertEqual("revision-after-tags", json.loads(parent["creation_identity"])["RevisionId"])

    def test_role_creation_rejects_mismatched_requested_tag(self):
        create_role = self.session.iam.create_role

        def create_with_wrong_tag(**params):
            receipt = create_role(**params)
            self.session.iam.roles[params["RoleName"]]["tags"]["purpose"] = "wrong"
            return receipt

        with patch.object(self.session.iam, "create_role", side_effect=create_with_wrong_tag):
            with self.assertRaisesRegex(ValueError, "creation tags did not match"):
                self.create_managed()
        self.assertEqual("UNVERIFIED", self.saved()["resources"][0]["status"])
        self.assertEqual([], self.session.lambdas.calls)

    def test_bundle_updates_both_and_deletes_function_before_role(self):
        run = self.create_managed()
        manifest = manifests.load(self.root, run)
        role, parent = manifest["resources"]
        tag = self.session.lambdas.tag_resource

        def update(Resource, Tags):
            tag(Resource=Resource, Tags=Tags)
            self.session.lambdas.functions[Resource]["RevisionId"] = "revision-after-update"

        with patch.object(self.session.lambdas, "tag_resource", side_effect=update):
            executor.change(self.session, self.root, manifest, [parent, role], "tag", {"purpose": "updated"})
        self.assertEqual("revision-after-update", json.loads(
            manifests.load(self.root, run)["resources"][1]["creation_identity"])["RevisionId"])
        self.assertEqual("updated", self.session.lambdas.tags[parent["id"]]["purpose"])
        self.assertEqual("updated", self.session.iam.roles[role["name"]]["tags"]["purpose"])
        original_delete = self.session.iam.delete_role

        def delete_role(RoleName):
            self.assertNotIn(parent["id"], self.session.lambdas.functions)
            saved_role, saved_parent = manifests.load(self.root, run)["resources"]
            self.assertEqual("DELETION_ASSUMED", saved_parent["status"])
            self.assertEqual("DELETE_PENDING", saved_role["status"])
            return original_delete(RoleName)

        clock = [datetime(2026, 12, 14, tzinfo=timezone.utc)]
        def sleep(seconds):
            clock[0] += timedelta(seconds=seconds)
        with patch.object(self.session.iam, "delete_role", side_effect=delete_role), \
                patch.object(executor, "now", side_effect=lambda: clock[0].isoformat()), \
                patch.object(executor, "sleep", side_effect=sleep):
            executor.change(self.session, self.root, manifest, [parent, role], "delete")
        role, parent = manifests.load(self.root, run)["resources"]
        self.assertEqual("DELETION_ASSUMED", role["status"])
        self.assertEqual("DELETION_ASSUMED", parent["status"])

    def test_bundle_recovers_acknowledged_function_tag_without_updating_role(self):
        run = self.create_managed()
        manifest = manifests.load(self.root, run)
        role, parent = manifest["resources"]
        tag = self.session.lambdas.tag_resource
        read = self.session.lambdas.list_tags

        def update(Resource, Tags):
            tag(Resource=Resource, Tags=Tags)
            self.session.lambdas.functions[Resource]["RevisionId"] = "revision-after-update"

        def interrupted_read(Resource):
            if manifests.load(self.root, run)["resources"][1].get("tag_acknowledged"):
                raise TimeoutError("interrupted tag readback")
            return read(Resource=Resource)

        with patch.object(self.session.lambdas, "tag_resource", side_effect=update), \
                patch.object(self.session.lambdas, "list_tags", side_effect=interrupted_read):
            with self.assertRaises(TimeoutError):
                executor.change(self.session, self.root, manifest, [parent, role], "tag", {"purpose": "updated"})
        role, parent = manifests.load(self.root, run)["resources"]
        self.assertTrue(parent["tag_acknowledged"])
        self.assertEqual("test", self.session.iam.roles[role["name"]]["tags"]["purpose"])
        results, unresolved = executor.recover(self.session, self.root, run)
        self.assertFalse(unresolved)
        self.assertTrue(any("verified active" in result for result in results))
        role, parent = manifests.load(self.root, run)["resources"]
        self.assertEqual("ACTIVE", parent["status"])
        self.assertEqual("revision-after-update", json.loads(parent["creation_identity"])["RevisionId"])
        self.assertEqual("test", self.session.iam.roles[role["name"]]["tags"]["purpose"])

    def test_role_replacement_blocks_all_deletion(self):
        run = self.create_managed()
        manifest = manifests.load(self.root, run)
        role, parent = manifest["resources"]
        self.session.iam.roles[role["name"]]["role"]["RoleId"] = "AROAREPLACED"
        with self.assertRaisesRegex(ValueError, "identity"):
            executor.change(self.session, self.root, manifest, [parent, role], "delete")
        self.assertFalse(any(name == "delete" for name, _ in self.session.lambdas.calls))

    def test_ambiguous_role_create_never_creates_function(self):
        self.session.iam.fail_create = True
        with self.assertRaises(TimeoutError):
            self.create_managed()
        role, parent = self.saved()["resources"]
        self.assertEqual("CREATING", role["status"])
        self.assertEqual("PLANNED", parent["status"])
        self.assertEqual([], self.session.lambdas.calls)
        self.assertTrue(executor.recover(self.session, self.root, self.saved()["run_id"])[1])

    def test_mismatched_role_create_preserves_arn_without_adoption(self):
        self.session.iam.mismatch = True
        with self.assertRaisesRegex(ValueError, "generation evidence"):
            self.create_managed()
        role = self.saved()["resources"][0]
        self.assertTrue(role["id"])
        self.assertFalse(role["created"])
        self.assertEqual([], self.session.lambdas.calls)

    def test_function_provisioning_timeout_preserves_arn_and_does_not_tag(self):
        create_function = self.session.lambdas.create_function
        def pending_create(**params):
            result = create_function(**params)
            self.session.lambdas.functions[result["FunctionArn"]]["State"] = "Pending"
            return result
        with patch.object(self.session.lambdas, "create_function", side_effect=pending_create), \
                patch.object(executor, "monotonic", side_effect=[0, 121]):
            with self.assertRaisesRegex(ValueError, "provisioning remains"):
                self.create_managed()
        role, parent = self.saved()["resources"]
        self.assertEqual("ACTIVE", role["status"])
        self.assertEqual("UNVERIFIED", parent["status"])
        self.assertTrue(parent["id"])
        self.assertFalse(any(name == "tag" for name, _ in self.session.lambdas.calls))

    def test_ambiguous_function_create_never_deletes_role(self):
        self.session.lambdas.fail_create = True
        with self.assertRaises(TimeoutError):
            self.create_managed()
        role, parent = self.saved()["resources"]
        self.assertEqual("ACTIVE", role["status"])
        self.assertEqual("CREATING", parent["status"])
        self.assertTrue(executor.recover(self.session, self.root, self.saved()["run_id"])[1])
        self.assertFalse(any(name == "delete" for name, _ in self.session.iam.events))

    def test_unknown_role_delete_is_never_retried(self):
        run = self.create_managed()
        manifest = manifests.load(self.root, run)
        role, parent = manifest["resources"]
        self.session.iam.fail_delete = True
        clock = [datetime(2026, 12, 14, tzinfo=timezone.utc)]
        def sleep(seconds):
            clock[0] += timedelta(seconds=seconds)
        with patch.object(executor, "now", side_effect=lambda: clock[0].isoformat()), \
                patch.object(executor, "sleep", side_effect=sleep):
            with self.assertRaises(TimeoutError):
                executor.change(self.session, self.root, manifest, [parent, role], "delete")
        pending = manifests.load(self.root, run)
        role, parent = pending["resources"]
        self.assertEqual("DELETE_PENDING", role["status"])
        self.assertEqual("DELETION_ASSUMED", parent["status"])
        with self.assertRaisesRegex(ValueError, "outcome is unknown"):
            executor.change(self.session, self.root, pending, [parent, role], "delete")
        self.assertEqual(1, sum(name == "delete" for name, _ in self.session.iam.events))

    def test_role_attached_to_instance_profile_is_not_deleted(self):
        run = self.create_managed()
        manifest = manifests.load(self.root, run)
        role, parent = manifest["resources"]
        self.session.iam.profiles = [{"InstanceProfileName": "external"}]
        clock = [datetime(2026, 12, 14, tzinfo=timezone.utc)]
        def sleep(seconds):
            clock[0] += timedelta(seconds=seconds)
        with patch.object(executor, "now", side_effect=lambda: clock[0].isoformat()), \
                patch.object(executor, "sleep", side_effect=sleep):
            with self.assertRaisesRegex(ValueError, "instance profile"):
                executor.change(self.session, self.root, manifest, [parent, role], "delete")
        role, parent = manifests.load(self.root, run)["resources"]
        self.assertEqual("ACTIVE", role["status"])
        self.assertEqual("DELETION_ASSUMED", parent["status"])
        self.assertFalse(any(name == "delete" for name, _ in self.session.iam.events))

    def test_role_read_access_denied_blocks_function_creation(self):
        with patch.object(self.session.iam, "get_role", side_effect=error("AccessDenied", "GetRole")):
            with self.assertRaises(ClientError):
                self.create_managed()
        role, parent = self.saved()["resources"]
        self.assertEqual("UNVERIFIED", role["status"])
        self.assertEqual("PLANNED", parent["status"])
        self.assertEqual([], self.session.lambdas.calls)

    def test_initial_tag_recovery_reports_incomplete_without_mutation(self):
        list_tags = self.session.iam.list_role_tags

        def fail_before_function_tagging(**params):
            if self.saved()["resources"][1]["status"] == "INIT_TAG_PENDING":
                raise error("Throttling", "ListRoleTags")
            return list_tags(**params)

        with patch.object(self.session.iam, "list_role_tags", side_effect=fail_before_function_tagging):
            with self.assertRaises(ClientError):
                self.create_managed()
        pending = self.saved()
        self.assertEqual("INIT_TAG_PENDING", pending["resources"][1]["status"])
        self.assertFalse(any(name == "tag" for name, _ in self.session.lambdas.calls))
        results, unresolved = executor.recover(self.session, self.root, pending["run_id"])
        self.assertTrue(unresolved)
        self.assertTrue(any("initial tags unverified" in result for result in results))
        self.assertEqual("INIT_TAG_PENDING", self.saved()["resources"][1]["status"])
        self.assertFalse(any(name == "tag" for name, _ in self.session.lambdas.calls))

    def test_role_with_new_policy_blocks_bundle_deletion(self):
        run = self.create_managed()
        manifest = manifests.load(self.root, run)
        role, parent = manifest["resources"]
        with patch.object(self.session.iam, "list_role_policies",
                          return_value={"PolicyNames": ["unexpected"], "IsTruncated": False}):
            with self.assertRaisesRegex(ValueError, "no attached or inline"):
                executor.change(self.session, self.root, manifest, [parent, role], "delete")
        self.assertFalse(any(name == "delete" for name, _ in self.session.lambdas.calls))

    def test_unverified_role_with_missing_initial_tags_is_not_activated(self):
        with patch.object(self.session.iam, "get_role", side_effect=error("NoSuchEntity", "GetRole")):
            with self.assertRaises(ValueError):
                self.create_managed()
        pending = self.saved()
        role = pending["resources"][0]
        self.session.iam.roles[role["name"]]["tags"].pop("purpose")
        results, unresolved = executor.recover(self.session, self.root, pending["run_id"])
        self.assertTrue(unresolved)
        self.assertIn("initial role tags unverified", results[0])
        self.assertEqual("UNVERIFIED", self.saved()["resources"][0]["status"])

    def test_recover_unstarted_function_allows_role_cleanup(self):
        with patch.object(self.session.iam, "get_role", side_effect=error("NoSuchEntity", "GetRole")):
            with self.assertRaises(ValueError):
                self.create_managed()
        pending = self.saved()
        run = pending["run_id"]
        role = pending["resources"][0]
        self.session.iam.roles[role["name"]]["tags"]["Owner"] = "external"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            results, unresolved = executor.recover(self.session, self.root, run)
        self.assertTrue(unresolved)
        self.assertIn("Owner", output.getvalue())
        self.assertTrue(any("requires cleanup" in item for item in results))
        pending = manifests.load(self.root, run)
        role, parent = pending["resources"]
        self.assertEqual("CANCELLED", parent["status"])
        clock = [datetime(2026, 12, 14, tzinfo=timezone.utc)]
        def sleep(seconds):
            clock[0] += timedelta(seconds=seconds)
        with patch.object(executor, "now", side_effect=lambda: clock[0].isoformat()), \
                patch.object(executor, "sleep", side_effect=sleep):
            executor.change(self.session, self.root, pending, [parent, role], "delete")
        role, parent = manifests.load(self.root, run)["resources"]
        self.assertEqual("DELETION_ASSUMED", role["status"])
        self.assertEqual("CANCELLED", parent["status"])

    def test_parent_identity_must_reference_recorded_role(self):
        run = self.create_managed()
        manifest = manifests.load(self.root, run)
        role, parent = manifest["resources"]
        identity = json.loads(parent["creation_identity"])
        identity["Role"] = f"arn:aws:iam::{ACCOUNT}:role/different"
        parent["creation_identity"] = json.dumps(identity)
        manifests.save(self.root, manifest)
        with self.assertRaisesRegex(ValueError, "recorded role"):
            executor.change(self.session, self.root, manifest, [parent, role], "delete")
        self.assertFalse(any(name == "delete" for name, _ in self.session.lambdas.calls))

    def test_cli_create_tag_delete_with_generated_bundle(self):
        from aws_cli.cli import main
        clock = [datetime(2026, 12, 14, tzinfo=timezone.utc)]
        def sleep(seconds):
            clock[0] += timedelta(seconds=seconds)
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                patch.object(executor, "now", side_effect=lambda: clock[0].isoformat()), \
                patch.object(executor, "sleep", side_effect=sleep), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, main(["create", "--types", "lambda",
                                      "--accept-lambda-risks", "--yes"]))
            run = self.saved()["run_id"]
            self.assertEqual(0, main(["tag", "--run", run, "--set", "purpose=updated", "--yes"]))
            self.assertEqual(0, main(["delete", "--run", run, "--yes"]))
        self.assertTrue(all(item["status"] == "DELETION_ASSUMED"
                            for item in manifests.load(self.root, run)["resources"]))

    def test_cli_resumes_role_cleanup_after_function_deletion(self):
        from aws_cli.cli import main
        run = self.create_managed()
        clock = [datetime(2026, 12, 14, tzinfo=timezone.utc)]
        def sleep(seconds):
            clock[0] += timedelta(seconds=seconds)
        self.session.iam.profiles = [{"InstanceProfileName": "external"}]
        with patch("aws_cli.cli.Path", return_value=self.root), \
                patch("aws_cli.cli.create_session", return_value=self.session), \
                patch.object(executor, "now", side_effect=lambda: clock[0].isoformat()), \
                patch.object(executor, "sleep", side_effect=sleep), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(1, main(["delete", "--run", run, "--yes"]))
            self.session.iam.profiles = []
            self.assertEqual(0, main(["delete", "--run", run, "--yes"]))
        self.assertTrue(all(item["status"] == "DELETION_ASSUMED"
                            for item in manifests.load(self.root, run)["resources"]))
