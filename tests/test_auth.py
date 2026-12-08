"""Tests for explicit credential selection and account safety."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import ANY, patch

from aws_cli.auth import AuthenticationError, create_session
from aws_cli.safety import AccountError, require_allowed_account


class AuthTests(unittest.TestCase):
    def test_environment_credentials_and_token_are_explicit(self):
        env = {
            "AWS_ACCESS_KEY_ID": "ASIAexample",
            "AWS_SECRET_ACCESS_KEY": "secret",
            "AWS_SESSION_TOKEN": "token",
            "AWS_PROFILE": "ignored",
        }
        with patch.dict(os.environ, env, clear=True), patch("aws_cli.auth.boto3.Session") as session:
            create_session()
        session.assert_called_once_with(
            botocore_session=ANY,
            aws_access_key_id="ASIAexample", aws_secret_access_key="secret",
            aws_session_token="token", region_name="us-east-1",
        )

    def test_missing_and_partial_credentials_fail_closed(self):
        for env in ({}, {"AWS_ACCESS_KEY_ID": "key"}, {"AWS_SECRET_ACCESS_KEY": "secret"},
                    {"AWS_ACCESS_KEY_ID": "ASIAkey", "AWS_SECRET_ACCESS_KEY": "secret"}):
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                with self.assertRaises(AuthenticationError):
                    create_session()

    def test_profile_is_from_shared_file_not_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials"
            path.write_text(
                "[dev]\naws_access_key_id = profile-key\n"
                "aws_secret_access_key = profile-secret\naws_session_token = profile-token\n",
                encoding="utf-8",
            )
            env = {"AWS_SHARED_CREDENTIALS_FILE": str(path),
                   "AWS_ACCESS_KEY_ID": "env-key", "AWS_SECRET_ACCESS_KEY": "env-secret"}
            with patch.dict(os.environ, env, clear=True), patch("aws_cli.auth.boto3.Session") as session:
                create_session("dev", "eu-west-1")
                session.assert_called_once_with(
                    botocore_session=ANY,
                    aws_access_key_id="profile-key", aws_secret_access_key="profile-secret",
                    aws_session_token="profile-token", region_name="eu-west-1",
                )
                with self.assertRaises(AuthenticationError):
                    create_session("missing")

    def test_profile_does_not_use_role_or_inherited_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials"
            env = {"AWS_SHARED_CREDENTIALS_FILE": str(path)}
            with patch.dict(os.environ, env, clear=True):
                for content in (
                    "[dev]\nrole_arn = example\nsource_profile = other\n",
                    "[DEFAULT]\naws_access_key_id = key\naws_secret_access_key = secret\n[dev]\n",
                ):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaises(AuthenticationError):
                        create_session("dev")

    def test_account_guard_requires_exact_account(self):
        require_allowed_account({"Account": "325880643273"})
        for identity in ({}, {"Account": "123456789012"}, {"Account": 325880643273}):
            with self.subTest(identity=identity), self.assertRaises(AccountError):
                require_allowed_account(identity)

    def test_real_session_ignores_ambient_profile(self):
        env = {
            "AWS_ACCESS_KEY_ID": "explicit-key", "AWS_SECRET_ACCESS_KEY": "secret",
            "AWS_PROFILE": "profile-that-does-not-exist",
        }
        with patch.dict(os.environ, env):
            session = create_session()
            self.assertEqual(session.get_credentials().access_key, "explicit-key")

    def test_env_file_credentials_are_isolated_and_not_exported(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text(
                "# Test credentials\nAWS_ACCESS_KEY_ID='file-key'\n"
                'AWS_SECRET_ACCESS_KEY="file-secret"\n', encoding="utf-8"
            )
            env = {"AWS_ACCESS_KEY_ID": "env-key", "AWS_SECRET_ACCESS_KEY": "env-secret",
                   "AWS_SESSION_TOKEN": "env-token"}
            with patch.dict(os.environ, env, clear=True), patch("aws_cli.auth.boto3.Session") as session:
                before = dict(os.environ)
                create_session(env_file=path)
                self.assertEqual(dict(os.environ), before)
            session.assert_called_once_with(
                botocore_session=ANY, aws_access_key_id="file-key",
                aws_secret_access_key="file-secret", aws_session_token=None,
                region_name="us-east-1",
            )

    def test_env_file_temporary_credentials_require_file_token(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("AWS_ACCESS_KEY_ID=ASIAexample\nAWS_SECRET_ACCESS_KEY=secret\n",
                            encoding="utf-8")
            with patch.dict(os.environ, {"AWS_SESSION_TOKEN": "env-token"}, clear=True):
                with self.assertRaises(AuthenticationError):
                    create_session(env_file=path)
                with path.open("a", encoding="utf-8") as file:
                    file.write("AWS_SESSION_TOKEN=file-token\n")
                with patch("aws_cli.auth.boto3.Session") as session:
                    create_session(env_file=path)
                    self.assertEqual(session.call_args.kwargs["aws_session_token"], "file-token")

    def test_env_file_never_expands_environment_variables(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text(
                "AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID}\nAWS_SECRET_ACCESS_KEY=file-secret\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "env-key"}, clear=True), \
                    patch("aws_cli.auth.boto3.Session") as session:
                create_session(env_file=path)
            self.assertEqual(session.call_args.kwargs["aws_access_key_id"], "${AWS_ACCESS_KEY_ID}")

    def test_default_does_not_load_env_file(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / ".env").write_text(
                "AWS_ACCESS_KEY_ID=file-key\nAWS_SECRET_ACCESS_KEY=file-secret\n",
                encoding="utf-8",
            )
            original = Path.cwd()
            try:
                os.chdir(directory)
                with patch.dict(os.environ, {}, clear=True), self.assertRaises(AuthenticationError):
                    create_session()
            finally:
                os.chdir(original)

    def test_env_file_invalid_inputs_and_profile_conflict(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            with self.assertRaises(AuthenticationError):
                create_session(env_file=path)
            with self.assertRaises(AuthenticationError):
                create_session(env_file=Path(directory))
            for content in (
                "AWS_ACCESS_KEY_ID=key\n",
                "AWS_ACCESS_KEY_ID=key\nAWS_SECRET_ACCESS_KEY='unclosed secret-marker\n",
                "AWS_ACCESS_KEY_ID=key\nAWS_SECRET_ACCESS_KEY=secret\ninvalid line\n",
                "AWS_ACCESS_KEY_ID=key\nAWS_ACCESS_KEY_ID=second\nAWS_SECRET_ACCESS_KEY=secret\n",
            ):
                path.write_text(content, encoding="utf-8")
                with self.subTest(content=content), self.assertRaises(AuthenticationError) as error:
                    create_session(env_file=path)
                self.assertNotIn("secret-marker", str(error.exception))
            path.write_bytes(b"\xff")
            with self.assertRaises(AuthenticationError):
                create_session(env_file=path)
            with self.assertRaises(AuthenticationError):
                create_session(profile="dev", env_file=path)


if __name__ == "__main__":
    unittest.main()
