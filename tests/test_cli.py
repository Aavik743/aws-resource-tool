"""Tests for CLI dispatch, menus and secret-safe errors."""

import io
import tempfile
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError, EndpointConnectionError

from aws_cli import registry
from aws_cli.cli import main


class CliTests(unittest.TestCase):
    def test_lambda_generated_bundle_requires_risk_confirmation_before_authentication(self):
        with patch("aws_cli.cli.create_session") as session, \
                patch("builtins.input", return_value="n"), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["create", "--types", "lambda", "--yes"]), 0)
        self.assertIn("lambda-execution-role, lambda", output.getvalue())
        self.assertIn("Cancelled", output.getvalue())
        session.assert_not_called()

    def test_lambda_generated_bundle_dispatches_without_package_or_role(self):
        with patch("aws_cli.cli.create_session", return_value=Mock()), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.cli.executor.create", return_value="run") as create, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(main(["create", "--types", "lambda",
                                   "--accept-lambda-risks", "--yes"]), 0)
        self.assertEqual(["lambda-execution-role", "lambda"], create.call_args.args[2])
        self.assertTrue(create.call_args.kwargs["bundle"]["managed_role"])

    def test_lambda_dispatches_explicit_configuration(self):
        args = ["create", "--types", "lambda", "--lambda-package", "approved.zip",
                "--lambda-runtime", "python3.12", "--lambda-handler", "app.handler",
                "--lambda-role-arn", "arn:aws:iam::325880643273:role/lambda-test",
                "--approve-lambda-package", "--accept-lambda-risks", "--yes"]
        with patch("aws_cli.cli.create_session", return_value=Mock()), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.cli.executor.create", return_value="run") as create, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(main(args), 0)
        self.assertEqual("approved.zip", create.call_args.kwargs["bundle"]["package_path"])
        self.assertEqual(["lambda"], create.call_args.args[2])

    def test_rds_instance_preview_requires_separate_cost_approval(self):
        args = ["create", "--types", "rds-db-instance", "--rds-engine", "postgres",
                "--rds-engine-version", "16.3", "--rds-instance-class", "db.t3.micro",
                "--rds-master-username", "dbadmin", "--accept-rds-risks", "--yes"]
        with patch("aws_cli.cli.create_session") as session, \
                patch("builtins.input", return_value="n"), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args), 0)
        session.assert_not_called()
        self.assertIn("rds-db-subnet-group", out.getvalue())
        self.assertIn("Cancelled", out.getvalue())

    def test_rds_instance_password_is_supplied_only_after_approval(self):
        args = ["create", "--types", "rds-db-instance", "--rds-engine", "postgres",
                "--rds-engine-version", "16.3", "--rds-instance-class", "db.t3.micro",
                "--rds-master-username", "dbadmin", "--accept-rds-risks",
                "--confirm-rds-cost", "--yes"]
        with patch("aws_cli.cli.create_session", return_value=Mock()), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.cli.getpass.getpass", return_value="test-password") as password, \
                patch("aws_cli.cli.executor.create", return_value="run") as create, \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args), 0)
        password.assert_called_once()
        self.assertEqual(create.call_args.kwargs["bundle"]["master_password"], "test-password")
        self.assertNotIn("test-password", out.getvalue())

    def test_rds_snapshot_requires_a_tracked_active_source(self):
        source_run = "146c4c1e-f4f2-4deb-b327-634efae988b4"
        args = ["create", "--types", "rds-db-snapshot", "--rds-source-run", source_run,
                "--accept-rds-risks", "--confirm-rds-cost", "--yes"]
        source = {"resources": [{"key": "db-key", "type": "rds-db-instance", "status": "ACTIVE"}]}
        with patch("aws_cli.cli.manifests.load", return_value=source), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.cli.create_session", return_value=Mock()), \
                patch("aws_cli.cli.executor.create", return_value="run") as create, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(main(args), 0)
        self.assertEqual(create.call_args.kwargs["bundle"]["source_key"], "db-key")
        self.assertEqual(create.call_args.kwargs["bundle"]["source_run"], source_run)
        source["resources"][0]["status"] = "DELETED"
        with patch("aws_cli.cli.manifests.load", return_value=source), \
                patch("aws_cli.cli.create_session") as session, redirect_stderr(io.StringIO()):
            self.assertEqual(main(args), 1)
        session.assert_not_called()

    def test_rds_options_are_rejected_for_other_types(self):
        with patch("aws_cli.cli.create_session") as session, redirect_stderr(io.StringIO()) as error:
            self.assertEqual(main(["create", "--types", "vpc", "--rds-engine", "postgres", "--yes"]), 1)
        self.assertIn("RDS options require", error.getvalue())
        session.assert_not_called()

    def test_rds_requires_configuration_before_authentication(self):
        for kind in ("rds-db-instance", "rds-db-snapshot"):
            with self.subTest(kind=kind), patch("aws_cli.cli.create_session") as session, \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(main(["create", "--types", kind, "--yes"]), 1)
                session.assert_not_called()

    def test_elbv2_tag_retry_requires_confirmation_and_dispatches(self):
        manifest = {"resources": [{"type": "elb-v2", "id": "alb-arn", "status": "TAG_PENDING",
                                   "pending_tags": {"purpose": "validation"}}]}
        session = Mock()
        with patch("aws_cli.cli.manifests.load", return_value=manifest), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.cli.create_session", return_value=session), \
                patch("aws_cli.cli.executor.retry_elbv2_tags") as retry, \
                patch("builtins.input", side_effect=["n", "y"]), redirect_stdout(io.StringIO()):
            args = ["status", "--run", "run", "--retry-elbv2-tags"]
            self.assertEqual(main(args), 0)
            retry.assert_not_called()
            self.assertEqual(main(args), 0)
        retry.assert_called_once_with(session, Path("manifests"), "run", "alb-arn",
                                      {"purpose": "validation"})

    def test_rejected_launch_recovery_requires_confirmation(self):
        with patch("aws_cli.cli.manifests.load"), \
                patch("aws_cli.cli.create_session") as create, \
                patch("builtins.input", return_value="n"), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["status", "--run", "run", "--recover",
                                   "--rejected-launch-event",
                                   "904fb4b3-a5a2-471f-8776-95f749381c0c"]), 0)
        create.assert_not_called()

    def test_rejected_launch_event_requires_recovery(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["status", "--run", "run",
                                   "--rejected-launch-event",
                                   "904fb4b3-a5a2-471f-8776-95f749381c0c"]), 1)

    def test_rejected_launch_recovery_dispatches_after_confirmation(self):
        session = Mock()
        with patch("aws_cli.cli.manifests.load"), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.cli.create_session", return_value=session), \
                patch("aws_cli.cli.executor.reconcile_rejected_launch",
                      return_value=("1/3 observations", True)) as recover, \
                patch("builtins.input", return_value="y"), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["status", "--run", "run", "--recover",
                                   "--rejected-launch-event",
                                   "904fb4b3-a5a2-471f-8776-95f749381c0c"]), 1)
        recover.assert_called_once_with(session, Path("manifests"), "run",
                                        "904fb4b3-a5a2-471f-8776-95f749381c0c")

    def test_whoami_uses_selected_profile_and_prints_identity(self):
        session = Mock(region_name="us-east-1")
        session.client.return_value.get_caller_identity.return_value = {
            "Account": "325880643273", "Arn": "arn:aws:iam::325880643273:user/test"
        }
        out = io.StringIO()
        with patch("aws_cli.auth.boto3.Session", return_value=session), \
                patch("aws_cli.cli.create_session", return_value=session) as create, \
                redirect_stdout(out):
            self.assertEqual(main(["whoami", "--profile", "dev"]), 0)
        create.assert_called_once_with("dev", None, None)
        self.assertIn("325880643273", out.getvalue())
        self.assertIn("arn:aws:iam::325880643273:user/test", out.getvalue())
        self.assertIn("us-east-1", out.getvalue())
        session.client.assert_called_once_with("sts")

    def test_aws_error_does_not_print_service_message(self):
        session = Mock()
        session.client.return_value.get_caller_identity.side_effect = ClientError(
            {"Error": {"Code": "Denied", "Message": "secret-value"}}, "GetCallerIdentity"
        )
        err = io.StringIO()
        with patch("aws_cli.cli.create_session", return_value=session), redirect_stderr(err):
            self.assertEqual(main(["whoami"]), 1)
        self.assertNotIn("secret-value", err.getvalue())
        self.assertIn("operation=GetCallerIdentity, code=Denied", err.getvalue())

    def test_aws_error_rejects_unsafe_diagnostic_fields(self):
        error = ClientError({"Error": {"Code": "bad code\nsecret-value",
                                       "Message": "secret-value"}},
                            "bad-operation\nsecret-value")
        err = io.StringIO()
        with patch("aws_cli.cli.run", side_effect=error), redirect_stderr(err):
            self.assertEqual(main(["whoami"]), 1)
        self.assertIn("operation=unknown, code=unknown", err.getvalue())
        self.assertNotIn("secret-value", err.getvalue())

    def test_network_error_does_not_expose_endpoint(self):
        error = EndpointConnectionError(endpoint_url="https://secret-value.example")
        err = io.StringIO()
        with patch("aws_cli.cli.run", side_effect=error), redirect_stderr(err):
            self.assertEqual(main(["whoami"]), 1)
        self.assertIn("EndpointConnectionError", err.getvalue())
        self.assertNotIn("secret-value", err.getvalue())

    def test_create_multiselect_and_cancel(self):
        from aws_cli.cli import select_numbers
        with patch("builtins.input", side_effect=["invalid", "1, 3"]), redirect_stdout(io.StringIO()):
            self.assertEqual(select_numbers(3), [1, 3])
        with patch("builtins.input", return_value="0"):
            self.assertEqual(select_numbers(3), [])

    def test_tag_and_delete_cancel_without_aws_calls(self):
        run = {"run_id": "test-run", "resources": [
            {"type": "lambda", "id": "test-function", "status": "ACTIVE"}
        ]}
        for command in ("tag", "delete"):
            with self.subTest(command=command), patch("builtins.input", return_value="0"), \
                    patch("aws_cli.cli.manifests.inventory", return_value=[run]), \
                    patch("aws_cli.cli.create_session") as session, redirect_stderr(io.StringIO()):
                self.assertEqual(main([command]), 0)
                session.assert_not_called()

    def test_status_prints_sqs_and_sns_manual_checks(self):
                suffix = "12345678-1234-4234-8234-123456789abc"
                queue = f"https://sqs.us-east-1.amazonaws.com/325880643273/aws-resource-{suffix}"
                topic = f"arn:aws:sns:us-east-1:325880643273:aws-resource-{suffix}"
                run = {"run_id": "run", "account": "325880643273", "region": "us-east-1", "resources": [
                    {"type": "sqs", "id": queue, "status": "DELETE_PENDING"},
                    {"type": "sns", "id": topic, "status": "DELETE_PENDING"},
                ]}
                output = io.StringIO()
                with patch("aws_cli.cli.manifests.inventory", return_value=[run]), redirect_stdout(output):
                    self.assertEqual(main(["status"]), 0)
                self.assertIn(f"sqs get-queue-attributes --queue-url {queue}", output.getvalue())
                self.assertIn(f"sns get-topic-attributes --topic-arn {topic}", output.getvalue())
                self.assertIn("not conclusive", output.getvalue())

    def test_status_prints_iam_policy_manual_check(self):
        arn = "arn:aws:iam::325880643273:policy/aws-resource-12345678-1234-4234-8234-123456789abc"
        run = {"run_id": "run", "account": "325880643273", "region": "us-east-1", "resources": [
            {"type": "iam-policy", "id": arn, "status": "DELETE_PENDING"}]}
        output = io.StringIO()
        with patch("aws_cli.cli.manifests.inventory", return_value=[run]), redirect_stdout(output):
            self.assertEqual(main(["status"]), 0)
        self.assertIn(f"iam get-policy --policy-arn {arn}", output.getvalue())
        self.assertIn("eventually consistent", output.getvalue())

    def test_status_prints_volume_and_recycle_bin_checks(self):
        run = {"run_id": "run", "account": "325880643273", "region": "us-east-1", "resources": [
            {"type": "ec2-volume", "id": "vol-0123456789abcdef0", "status": "DELETE_PENDING"}]}
        output = io.StringIO()
        with patch("aws_cli.cli.manifests.inventory", return_value=[run]), redirect_stdout(output):
            self.assertEqual(main(["status"]), 0)
        self.assertIn("ec2 describe-volumes --volume-ids vol-0123456789abcdef0", output.getvalue())
        self.assertIn("ec2 list-volumes-in-recycle-bin --volume-ids vol-0123456789abcdef0",
                      output.getvalue())
        self.assertIn("not proof of permanent deletion", output.getvalue())

    def test_assumed_volume_deletion_is_explicitly_unverified(self):
        run = {"run_id": "run", "account": "325880643273", "region": "us-east-1", "resources": [
            {"type": "ec2-volume", "id": "vol-0123456789abcdef0", "status": "DELETION_ASSUMED"}]}
        output = io.StringIO()
        with patch("aws_cli.cli.manifests.inventory", return_value=[run]), redirect_stdout(output):
            self.assertEqual(main(["status"]), 0)
        self.assertIn("best-effort only; deletion unverified, charges may continue", output.getvalue())

    def test_refresh_pending_volume_reports_retention_without_assuming_absence(self):
        session = Mock(region_name="us-east-1")
        resource = {"type": "ec2-volume", "id": "vol-0123456789abcdef0",
                    "status": "DELETE_PENDING", "creation_identity": "identity"}
        run = {"run_id": "run", "account": "325880643273", "region": "us-east-1",
               "resources": [resource]}
        handler = Mock()
        handler.deletion_observation.return_value = (False, "Recycle Bin record found")
        output = io.StringIO()
        with patch("aws_cli.cli.manifests.inventory", return_value=[run]), \
                patch("aws_cli.cli.create_session", return_value=session), \
                patch("aws_cli.cli.caller_identity", return_value={"Account": "325880643273"}), \
                patch("aws_cli.cli.executor.handler_for", return_value=handler), redirect_stdout(output):
            self.assertEqual(main(["status", "--refresh"]), 0)
        self.assertIn("Recycle Bin record found", output.getvalue())
        self.assertNotIn("AWS_ABSENT", output.getvalue())
        handler.deletion_observation.assert_called_once_with(session, resource["id"], "identity")
        handler.exists.assert_not_called()

    def test_volume_manual_checks_refuse_unsafe_id(self):
        from aws_cli.cli import deletion_check_commands
        manifest = {"account": "325880643273", "region": "us-east-1"}
        lines = deletion_check_commands(manifest, {"type": "ec2-volume", "id": "vol-01234567;danger"})
        self.assertIn("invalid EBS volume ID", lines[0])

    def test_flags_and_status_fail_closed(self):
        for args in (["tag", "--run", "x"], ["delete", "--run", "x"]):
            with self.subTest(args=args), patch("aws_cli.cli.create_session") as session, \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), 1)
                session.assert_not_called()

    def test_unimplemented_type_is_blocked_before_authentication(self):
        for kind in ("ssm", "apigw-http", "eks"):
            error = io.StringIO()
            with self.subTest(kind=kind), patch("aws_cli.cli.create_session") as session, \
                    redirect_stderr(error):
                self.assertEqual(main(["create", "--types", kind, "--yes"]), 1)
                self.assertIn("blocked", error.getvalue())
                session.assert_not_called()

    def test_eks_requires_supplied_role_before_authentication(self):
        with patch("aws_cli.cli.create_session") as session, redirect_stderr(io.StringIO()) as error:
            self.assertEqual(main(["create", "--types", "eks-cluster", "--yes"]), 1)
        self.assertIn("cluster role", error.getvalue())
        session.assert_not_called()

    def test_instance_bundle_preview_requires_approved_inputs_and_expands_dependencies(self):
        blocked = {key: value for key, value in registry.BLOCKED.items() if key != "ec2-instance"}
        output = io.StringIO()
        with patch.dict(registry.BLOCKED, blocked, clear=True), \
                patch("aws_cli.cli.create_session") as session, \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.cli.executor.create", return_value=None) as create, redirect_stdout(output):
            code = main(["create", "--types", "ec2-instance", "--ami-id", "ami-0123456789abcdef0",
                         "--instance-type", "t3.micro", "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("vpc, subnet, security-group, ec2-instance", output.getvalue())
        self.assertEqual(create.call_args.kwargs["bundle"],
                         {"image_id": "ami-0123456789abcdef0", "instance_type": "t3.micro"})
        self.assertEqual(create.call_args.args[2], ["vpc", "subnet", "security-group", "ec2-instance"])
        session.assert_called_once()

    def test_instance_bundle_requires_explicit_risk_acceptance_even_with_yes(self):
        blocked = {key: value for key, value in registry.BLOCKED.items() if key != "ec2-instance"}
        with patch.dict(registry.BLOCKED, blocked, clear=True), \
                patch("builtins.input", return_value="n"), \
                patch("aws_cli.cli.create_session") as session, redirect_stdout(io.StringIO()):
            code = main(["create", "--types", "ec2-instance", "--ami-id", "ami-0123456789abcdef0",
                         "--instance-type", "t3.micro", "--yes"])
        self.assertEqual(code, 0)
        session.assert_not_called()

    def test_instance_dry_run_validates_real_executor_plan_without_mutations(self):
        session = Mock(region_name="us-east-1")
        output = io.StringIO()
        with patch("aws_cli.cli.create_session", return_value=session), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.executor.guard", return_value={"Account": "325880643273", "Arn": "test"}), \
                redirect_stdout(output):
            code = main(["create", "--types", "ec2-instance", "--ami-id", "ami-0123456789abcdef0",
                         "--instance-type", "t3.micro", "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("Dry run; no resources created.", output.getvalue())
        session.client.assert_not_called()

    def test_instance_bundle_rejects_missing_ami_before_authentication(self):
        blocked = {key: value for key, value in registry.BLOCKED.items() if key != "ec2-instance"}
        with patch.dict(registry.BLOCKED, blocked, clear=True), \
                patch("aws_cli.cli.create_session") as session, redirect_stderr(io.StringIO()):
            self.assertEqual(main(["create", "--types", "ec2-instance", "--instance-type", "t3.micro"]), 1)
        session.assert_not_called()

    def test_instance_cleanup_preview_selects_all_network_children(self):
        parent = {"key": "parent", "type": "ec2-instance", "id": "i-1", "status": "DELETION_ASSUMED",
                  "children": {"network_interfaces": ["eni-1"], "volumes": {}}}
        network = [{"key": kind, "type": kind, "id": kind + "-1", "status": "ACTIVE",
                    "managed_parent": "parent"} for kind in ("vpc", "subnet", "security-group")]
        run = {"run_id": "run", "resources": network + [parent]}
        output = io.StringIO()
        with patch("aws_cli.cli.manifests.inventory", return_value=[run]), \
                patch("aws_cli.cli.create_session"), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.cli.executor.change") as change, redirect_stdout(output):
            self.assertEqual(main(["delete", "--run", "run", "--yes"]), 0)
        self.assertEqual(change.call_args.args[3], network)
        self.assertIn("Generated children", output.getvalue())
        self.assertIn("permanently lost", output.getvalue())

    def test_cancelled_instance_offers_network_as_one_cleanup_group(self):
        parent = {"key": "parent", "type": "ec2-instance", "id": None, "status": "CANCELLED"}
        network = [{"key": kind, "type": kind, "id": kind + "-1", "status": "ACTIVE",
                    "managed_parent": "parent"} for kind in ("vpc", "subnet")]
        run = {"run_id": "run", "resources": network + [parent]}
        output = io.StringIO()
        with patch("aws_cli.cli.manifests.inventory", return_value=[run]), \
                patch("aws_cli.cli.create_session"), \
                patch("aws_cli.cli.manifests.locked", return_value=nullcontext()), \
                patch("aws_cli.cli.executor.change") as change, redirect_stdout(output):
            self.assertEqual(main(["delete", "--run", "run", "--yes"]), 0)
        self.assertEqual(change.call_args.args[3], network)
        self.assertIn("<instance not launched>", output.getvalue())

    def test_nat_gateway_requires_explicit_public_network(self):
        error = io.StringIO()
        with patch("aws_cli.cli.create_session") as session, redirect_stderr(error):
            self.assertEqual(main(["create", "--types", "vpc,nat-gateway", "--yes"]), 1)
            self.assertIn("requires --nat-public-network", error.getvalue())
            session.assert_not_called()
        output = io.StringIO()
        with patch("builtins.input", return_value="0"), redirect_stdout(output):
            self.assertEqual(main(["create"]), 0)
        self.assertIn("eip: Elastic IP address; charges apply [mock-tested]", output.getvalue())
        self.assertIn("nat-gateway: Public NAT gateway", output.getvalue())
        self.assertIn("[mock-tested]", output.getvalue())

    def test_ssm_is_not_in_the_create_catalog(self):
        self.assertNotIn("ssm", dict(registry.CATALOG))

    def test_missing_manifest_directory_fails_before_authentication(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch("aws_cli.cli.Path", return_value=Path(directory) / "missing"), \
                patch("aws_cli.cli.create_session") as session, redirect_stderr(io.StringIO()):
            self.assertEqual(main(["status"]), 1)
            session.assert_not_called()

    def test_status_explains_pending_deletion_evidence(self):
        bucket = "aws-resource-12345678-1234-4234-8234-123456789abc"
        table = "arn:aws:dynamodb:us-east-1:325880643273:table/aws-resource-test"
        run = {"run_id": "run", "account": "325880643273", "region": "us-east-1", "resources": [
            {"type": "s3", "id": f"arn:aws:s3:::{bucket}", "status": "DELETE_PENDING",
             "delete_acknowledged": True},
            {"type": "dynamodb", "id": table, "status": "DELETE_PENDING"},
            {"type": "s3", "id": "active", "status": "ACTIVE"},
        ]}
        output = io.StringIO()
        with patch("aws_cli.cli.manifests.inventory", return_value=[run]), \
                patch("aws_cli.cli.create_session") as session, redirect_stdout(output):
            self.assertEqual(main(["status"]), 0)
        lines = output.getvalue().splitlines()
        text = "\n".join(lines)
        self.assertIn("DELETE_PENDING (AWS acknowledged delete request; completion unconfirmed)", text)
        self.assertIn("DELETE_PENDING (delete outcome unknown; manual investigation required)", text)
        self.assertIn(f"s3api head-bucket --bucket {bucket} --expected-bucket-owner 325880643273", text)
        self.assertIn(f"dynamodb describe-table --table-name {table} --query Table.TableStatus", text)
        self.assertIn("HeadBucket 400/403/404 is ambiguous", text)
        self.assertIn("eventually consistent read", text)
        self.assertIn("does not read this tool's --env-file", text)
        self.assertTrue(lines[-1].endswith("active ACTIVE"))
        session.assert_not_called()

    def test_status_refuses_unsafe_manual_commands(self):
        run = {"run_id": "run", "account": "325880643273", "region": "us-east-1", "resources": [
            {"type": "dynamodb", "id": "arn:aws:dynamodb:us-east-1:325880643273:table/x;danger",
             "status": "DELETE_PENDING"}
        ]}
        output = io.StringIO()
        with patch("aws_cli.cli.manifests.inventory", return_value=[run]), redirect_stdout(output):
            self.assertEqual(main(["status"]), 0)
        self.assertIn("Manual command unavailable", output.getvalue())
        self.assertNotIn("dynamodb describe-table", output.getvalue())

    def test_help_and_unknown_verbs(self):
        for args, code in ((["create", "--help"], 0), (["s3", "ls"], 2)):
            with self.subTest(args=args), redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit:
                main(args)
            self.assertEqual(exit.exception.code, code)

    def test_env_file_option_and_profile_conflict_for_all_verbs(self):
        from aws_cli.cli import create_parser

        parser = create_parser()
        for verb in ("create", "tag", "delete", "status", "whoami"):
            with self.subTest(verb=verb):
                args = parser.parse_args([verb, "--env-file", "keys.env"])
                self.assertEqual(args.env_file, Path("keys.env"))
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit:
                    parser.parse_args([verb, "--env-file", "keys.env", "--profile", "dev"])
                self.assertEqual(exit.exception.code, 2)

    def test_env_file_does_not_prevent_interactive_menu(self):
        with patch("aws_cli.registry.HANDLERS", {"s3": Mock()}), \
                patch("builtins.input", return_value="0"), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["create", "--env-file", "keys.env"]), 0)

    def test_whoami_passes_env_file(self):
        session = Mock(region_name="us-east-1")
        session.client.return_value.get_caller_identity.return_value = {
            "Account": "325880643273", "Arn": "test-arn"
        }
        with patch("aws_cli.cli.create_session", return_value=session) as create, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(main(["whoami", "--env-file", "keys.env"]), 0)
        create.assert_called_once_with(None, None, Path("keys.env"))

    def test_malformed_env_file_does_not_expose_secret(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("AWS_SECRET_ACCESS_KEY='secret-marker\n", encoding="utf-8")
            output, error = io.StringIO(), io.StringIO()
            with redirect_stdout(output), redirect_stderr(error):
                self.assertEqual(main(["whoami", "--env-file", str(path)]), 1)
            self.assertIn("Malformed credentials file", error.getvalue())
            self.assertNotIn("secret-marker", output.getvalue() + error.getvalue())


if __name__ == "__main__":
    unittest.main()
