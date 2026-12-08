"""Strict access-key authentication and caller identity."""

import configparser
import os
import re
import shlex
from pathlib import Path

import boto3
import botocore.session


class AuthenticationError(ValueError):
    """Credentials are missing or invalid."""


def read_env_file(path: Path) -> dict[str, str]:
    """Read simple KEY=VALUE lines without expanding environment variables."""
    try:
        lines = path.expanduser().read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError, RuntimeError) as exc:
        raise AuthenticationError("Cannot read credentials file as UTF-8.") from exc

    values = {}
    for number, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            parts = shlex.split(line, comments=False)
        except ValueError as exc:
            raise AuthenticationError(f"Malformed credentials file at line {number}.") from exc
        if len(parts) != 1:
            raise AuthenticationError(f"Malformed credentials file at line {number}.")
        key, separator, value = parts[0].partition("=")
        if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or key in values:
            raise AuthenticationError(f"Malformed credentials file at line {number}.")
        values[key] = value
    return values


def create_session(
    profile: str | None = None, region: str | None = None, env_file: Path | None = None
):
    """Create a session using exactly one explicit credential source."""
    if profile is not None and env_file is not None:
        raise AuthenticationError("Choose either a profile or a credentials file.")
    if profile is not None:
        credentials_file = os.environ.get("AWS_SHARED_CREDENTIALS_FILE")
        path = (Path(credentials_file).expanduser() if credentials_file
                else Path.home() / ".aws" / "credentials")
        config = configparser.RawConfigParser()
        try:
            with path.open(encoding="utf-8") as file:
                config.read_file(file)
        except (OSError, configparser.Error) as exc:
            raise AuthenticationError("Cannot read shared credentials file.") from exc
        if not config.has_section(profile):
            raise AuthenticationError("Named profile not found in shared credentials file.")
        if config.defaults():
            raise AuthenticationError("Shared credentials file must not contain DEFAULT values.")
        values = config[profile]
        access_key = values.get("aws_access_key_id", "").strip()
        secret_key = values.get("aws_secret_access_key", "").strip()
        token = values.get("aws_session_token", "").strip()
    else:
        values = read_env_file(env_file) if env_file is not None else os.environ
        access_key = values.get("AWS_ACCESS_KEY_ID", "").strip()
        secret_key = values.get("AWS_SECRET_ACCESS_KEY", "").strip()
        token = values.get("AWS_SESSION_TOKEN", "").strip()

    if not access_key or not secret_key:
        raise AuthenticationError("An access key ID and secret access key are required.")
    if access_key.startswith("ASIA") and not token:
        raise AuthenticationError("Temporary access keys require a session token.")

    return boto3.Session(
        botocore_session=botocore.session.Session(profile="default"),
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        aws_session_token=token or None,
        region_name=region or os.environ.get("AWS_REGION")
        or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1",
    )


def caller_identity(session) -> dict:
    """Fetch the caller's AWS identity."""
    return session.client("sts").get_caller_identity()
