"""CLI for identity and the not-yet-implemented resource operations."""

import argparse
import re
import sys
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from . import executor, manifests, registry, tags
from .auth import AuthenticationError, caller_identity, create_session
from .handlers.s3 import S3Handler
from .safety import AccountError, EXPECTED_ACCOUNT


def create_parser() -> argparse.ArgumentParser:
    """Create the command parser."""
    parser = argparse.ArgumentParser(description="Account-restricted AWS resource tool")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("create", "tag", "delete", "status", "whoami"):
        command = commands.add_parser(name)
        credentials = command.add_mutually_exclusive_group()
        credentials.add_argument("--profile", help="Named shared-credentials profile")
        credentials.add_argument("--env-file", type=Path, help="Explicit credentials file")
        command.add_argument("--region", help="AWS region (default: us-east-1)")
        if name == "create":
            command.add_argument("--types", help="Comma-separated resource types")
            command.add_argument("--quantity", type=int, default=1)
            command.add_argument("--set", dest="tag_values", action="append", default=[])
            command.add_argument("--depends-on", action="append", default=[],
                                 help="Explicit CHILD=PARENT dependency between selected types")
        if name in ("tag", "delete", "status"):
            command.add_argument("--run", help="Tracked run ID")
        if name == "tag":
            command.add_argument("--set", dest="tag_values", action="append", default=[], help="Tag key=value")
            command.add_argument("--remove", action="append", default=[])
            command.add_argument("--arn", help="Tracked resource ARN")
        if name in ("create", "tag", "delete"):
            command.add_argument("--dry-run", action="store_true")
            command.add_argument("--yes", action="store_true")
        if name == "status":
            status_action = command.add_mutually_exclusive_group()
            status_action.add_argument("--refresh", action="store_true")
            status_action.add_argument("--recover", action="store_true")
    return parser


def select_numbers(count: int) -> list[int]:
    """Select one or more numbered entries, or cancel."""
    while True:
        choice = input("Select numbers separated by commas, all, or 0 to cancel: ").strip()
        if choice.lower() in ("0", "cancel", "q"):
            return []
        if choice.lower() == "all" and count:
            return list(range(1, count + 1))
        parts = choice.split(",")
        if count and all(part.strip().isdigit() for part in parts):
            numbers = [int(part.strip()) for part in parts]
            if all(1 <= number <= count for number in numbers):
                return list(dict.fromkeys(numbers))
        print("Invalid selection.")


def confirm(message: str) -> bool:
    return input(f"{message} [y/N]: ").strip().lower() in ("y", "yes")


def create_menu() -> list[str]:
    available = []
    for key, description in registry.CATALOG:
        if key in registry.HANDLERS:
            available.append(key)
            readiness = registry.READINESS.get(key, "implemented-untested")
            print(f"{len(available)}. {key}: {description} [{readiness}]")
        else:
            reason = registry.BLOCKED.get(key, "Not implemented.")
            print(f"   {key}: {description} [blocked: {reason}]")
    if not available:
        raise ValueError("No implemented resource types are available.")
    return [available[number - 1] for number in select_numbers(len(available))]


def deletion_check_commands(manifest: dict, resource: dict) -> list[str]:
    """Provide safe, read-only AWS CLI commands for supported pending resources."""
    kind = resource["type"]
    if kind not in ("s3", "dynamodb", "sqs", "sns", "iam-policy"):
        return []
    region, resource_id = manifest.get("region"), resource.get("id")
    if manifest.get("account") != EXPECTED_ACCOUNT or not isinstance(region, str) or \
            not re.fullmatch(r"[a-z0-9-]+", region) or not isinstance(resource_id, str):
        return ["  Manual command unavailable: invalid account, region, or resource ID."]
    if kind == "s3":
        try:
            bucket = S3Handler.bucket_name(resource_id)
        except ValueError:
            return ["  Manual command unavailable: invalid S3 bucket ARN."]
        operation = f"s3api head-bucket --bucket {bucket} --expected-bucket-owner {EXPECTED_ACCOUNT}"
        caveat = "  HeadBucket 400/403/404 is ambiguous; also check the S3 console."
    elif kind == "dynamodb":
        pattern = rf"arn:aws:dynamodb:{re.escape(region)}:{EXPECTED_ACCOUNT}:table/[A-Za-z0-9_.-]{{3,255}}"
        if not re.fullmatch(pattern, resource_id):
            return ["  Manual command unavailable: invalid DynamoDB table ARN."]
        operation = f"dynamodb describe-table --table-name {resource_id} --query Table.TableStatus --output text"
        caveat = "  ResourceNotFoundException can reflect an eventually consistent read; also check the console."
    elif kind == "iam-policy":
        pattern = rf"arn:aws:iam::{EXPECTED_ACCOUNT}:policy/aws-resource-[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}"
        if not re.fullmatch(pattern, resource_id):
            return ["  Manual command unavailable: invalid IAM policy ARN."]
        operation = f"iam get-policy --policy-arn {resource_id}"
        caveat = "  IAM reads are eventually consistent; also check the IAM console and policy ID."
    elif kind == "sqs":
        pattern = rf"https://sqs\.{re.escape(region)}\.amazonaws\.com/{EXPECTED_ACCOUNT}/aws-resource-[0-9a-f-]+"
        if not re.fullmatch(pattern, resource_id):
            return ["  Manual command unavailable: invalid SQS queue URL."]
        operation = f"sqs get-queue-attributes --queue-url {resource_id} --attribute-names QueueArn"
        caveat = "  A missing-queue error is not conclusive; also check the SQS console."
    else:
        pattern = rf"arn:aws:sns:{re.escape(region)}:{EXPECTED_ACCOUNT}:aws-resource-[0-9a-f-]+"
        if not re.fullmatch(pattern, resource_id):
            return ["  Manual command unavailable: invalid SNS topic ARN."]
        operation = f"sns get-topic-attributes --topic-arn {resource_id} --query Attributes.TopicArn --output text"
        caveat = "  A not-found error is not conclusive; also check the SNS console."
    aws = "aws.exe" if sys.platform == "win32" else "aws"
    return [
        "  Verify manually with the official AWS CLI (it does not read this tool's --env-file).",
        f"  Confirm account {EXPECTED_ACCOUNT}: {aws} sts get-caller-identity --query Account --output text --region {region}",
        f"  Check deletion: {aws} {operation} --region {region}",
        caveat,
    ]


def run(args: argparse.Namespace) -> int:
    """Dispatch the requested command."""
    if args.command == "whoami":
        session = create_session(args.profile, args.region, args.env_file)
        identity = caller_identity(session)
        print(f"Account: {identity['Account']}")
        print(f"ARN: {identity['Arn']}")
        print(f"Region: {session.region_name}")
        return 0
    root = Path("manifests")
    if args.command == "status":
        if args.recover:
            if not args.run:
                raise ValueError("Recovery requires --run.")
            manifests.load(root, args.run)
            session = create_session(args.profile, args.region, args.env_file)
            with manifests.locked(root):
                results, unresolved = executor.recover(session, root, args.run)
            for result in results:
                print(result)
            if not results:
                print("No pending operations to reconcile.")
            return 1 if unresolved else 0
        runs = manifests.inventory(root, args.run)
        if args.refresh:
            session = create_session(args.profile, args.region, args.env_file)
            identity = caller_identity(session)
        for manifest in runs:
            if args.refresh and (manifest.get("account") != identity.get("Account")
                                 or manifest.get("region") != session.region_name):
                raise ValueError("Manifest account or region does not match the caller.")
            for resource in manifest["resources"]:
                output = f"{manifest['run_id']} {resource['type']} {resource['id']} {resource['status']}"
                if resource["status"] == "DELETE_PENDING":
                    if resource.get("delete_acknowledged") is True:
                        output += " (AWS acknowledged delete request; completion unconfirmed)"
                    else:
                        output += " (delete outcome unknown; manual investigation required)"
                if args.refresh and resource["id"] is not None and resource["status"] != "DELETED":
                    handler = executor.handler_for(resource["type"])
                    output += " AWS_PRESENT" if handler.exists(session, resource["id"]) else " AWS_ABSENT"
                print(output)
                if resource["status"] == "DELETE_PENDING":
                    for instruction in deletion_check_commands(manifest, resource):
                        print(instruction)
        if not any(run["resources"] for run in runs):
            print("No tool-managed resources found.")
        return 0
    if args.command == "create":
        if args.quantity < 1:
            raise ValueError("Quantity must be positive.")
        kinds = args.types.split(",") if args.types else create_menu()
        if not kinds:
            print("Cancelled.")
            return 0
        for kind in kinds:
            executor.handler_for(kind)
        if not args.types:
            expanded = []
            for kind in kinds:
                quantity = input(f"Quantity for {kind} (0 cancels): ").strip()
                if quantity == "0":
                    print("Cancelled.")
                    return 0
                if not quantity.isdigit() or int(quantity) < 1:
                    raise ValueError("Quantity must be a positive integer.")
                expanded.extend([kind] * int(quantity))
            kinds = expanded
            if not args.tag_values:
                value = input("Optional tag KEY=VALUE (blank to skip): ").strip()
                if value:
                    args.tag_values = [value]
        else:
            kinds = kinds * args.quantity
        changes = tags.parse_changes(args.tag_values, []) if args.tag_values else {}
        plan = executor.plan_for_types(kinds, args.depends_on)
        print(f"Create preview: {', '.join(item.kind for item in plan)}")
        for edge in args.depends_on:
            print(f"Dependency: {edge}")
        if not args.dry_run and not args.yes and not confirm("Proceed"):
            print("Cancelled.")
            return 0
        session = create_session(args.profile, args.region, args.env_file)
        with manifests.locked(root):
            run_id = executor.create(session, root, kinds, changes, args.dry_run, plan=plan)
        print(f"Run completed: {run_id}" if run_id else "Dry run; no resources created.")
        return 0
    runs = manifests.inventory(root, args.run)
    if len(runs) != 1 and args.run:
        raise ValueError("Select exactly one run.")
    candidates = [(run, resource) for run in runs for resource in run["resources"]
                  if resource.get("status") == "ACTIVE"]
    if getattr(args, "arn", None):
        candidates = [(run, resource) for run, resource in candidates if resource.get("id") == args.arn]
    if not candidates:
        raise ValueError("No matching tracked active resources found.")
    if args.run or getattr(args, "arn", None):
        selected = candidates
    else:
        for number, (run, resource) in enumerate(candidates, 1):
            print(f"{number}. {run['run_id']} {resource['type']} {resource['id']}")
        selected = [candidates[number - 1] for number in select_numbers(len(candidates))]
    if not selected:
        print("Cancelled.")
        return 0
    if len({run["run_id"] for run, _ in selected}) != 1:
        raise ValueError("Select resources from one run at a time.")
    changes = None
    if args.command == "tag":
        tag_values = args.tag_values
        if not tag_values and not args.remove:
            if args.run or args.arn:
                raise ValueError("Specify --set or --remove for flag-driven tagging.")
            value = input("Tag KEY=VALUE (or 0 to cancel): ").strip()
            if value == "0":
                print("Cancelled.")
                return 0
            tag_values = [value]
        changes = tags.parse_changes(tag_values, args.remove)
    print(f"{args.command.capitalize()} preview: " + ", ".join(item["id"] for _, item in selected))
    if not args.dry_run and not args.yes and not confirm("Proceed"):
        print("Cancelled.")
        return 0
    session = create_session(args.profile, args.region, args.env_file)
    with manifests.locked(root):
        executor.change(session, root, selected[0][0], [item for _, item in selected],
                        args.command, changes, args.dry_run)
    print("Dry run; no resources changed." if args.dry_run else "Operation complete.")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and report errors without exposing credentials."""
    try:
        return run(create_parser().parse_args(argv))
    except AuthenticationError as exc:
        print(f"Authentication error: {exc}", file=sys.stderr)
        return 1
    except (ValueError, AccountError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        operation = exc.operation_name
        code = code if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", code) else "unknown"
        operation = operation if isinstance(operation, str) and re.fullmatch(
            r"[A-Za-z0-9_]{1,100}", operation
        ) else "unknown"
        print(f"AWS request failed: operation={operation}, code={code}; "
              "check permissions and pending run status.", file=sys.stderr)
        return 1
    except BotoCoreError as exc:
        print(f"AWS request failed: {type(exc).__name__}; "
              "check credentials, network and pending run status.", file=sys.stderr)
        return 1
    except EOFError:
        print("\nInput ended; cancelled.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
