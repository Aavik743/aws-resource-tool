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
            command.add_argument("--nat-public-network", action="store_true",
                                 help="Explicitly configure dedicated public networking for a NAT gateway")
            command.add_argument("--confirm-nat-cost", action="store_true",
                                 help="Explicitly approve ongoing NAT gateway charges")
            command.add_argument("--ami-id", help="Operator-approved EBS-backed AMI ID for an instance or ASG bundle")
            command.add_argument("--instance-type", help="EC2 instance type for the approved AMI")
            command.add_argument("--accept-instance-risks", action="store_true",
                                 help="Accept best-effort child ownership and cleanup risks")
            command.add_argument("--accept-asg-risks", action="store_true",
                                 help="Accept ASG name collision, adoption and replacement risks")
            command.add_argument("--accept-asg-cleanup-risks", action="store_true",
                                 help="Accept best-effort ASG bundle deletion observations")
            command.add_argument("--service-linked-role-arn",
                                 help="Existing Auto Scaling service-linked role ARN for an ASG")
            command.add_argument("--listener-port", type=int,
                                 help="Required listener port for elb-classic or elb-v2")
            command.add_argument("--lb-type", choices=("application", "network"),
                                 help="ELBv2 type (default: application)")
            command.add_argument("--accept-elbv2-risks", action="store_true",
                                 help="Accept best-effort ELBv2 ownership and deletion risks")
            command.add_argument("--accept-classic-elb-risks", action="store_true",
                                 help="Accept Classic ELB name-replacement and deletion risks")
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
            status_action.add_argument("--retry-elbv2-tags", action="store_true",
                                       help="Reapply one pending ELBv2 tag operation after confirmation")
            command.add_argument("--rejected-launch-event",
                                 help="CloudTrail event ID for explicit rejected-instance recovery")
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
        if key in registry.HANDLERS and key not in registry.BLOCKED:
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
    if kind not in ("s3", "dynamodb", "sqs", "sns", "iam-policy", "ec2-volume"):
        return []
    region, resource_id = manifest.get("region"), resource.get("id")
    if manifest.get("account") != EXPECTED_ACCOUNT or not isinstance(region, str) or \
            not re.fullmatch(r"[a-z0-9-]+", region) or not isinstance(resource_id, str):
        return ["  Manual command unavailable: invalid account, region, or resource ID."]
    if kind == "ec2-volume":
        if not re.fullmatch(r"vol-(?:[0-9a-f]{8}|[0-9a-f]{17})", resource_id):
            return ["  Manual command unavailable: invalid EBS volume ID."]
        aws = "aws.exe" if sys.platform == "win32" else "aws"
        return [
            "  Verify manually with the official AWS CLI (it does not read this tool's --env-file).",
            f"  Confirm account {EXPECTED_ACCOUNT}: {aws} sts get-caller-identity --query Account --output text --region {region}",
            f"  Check EC2: {aws} ec2 describe-volumes --volume-ids {resource_id} --region {region}",
            f"  Check Recycle Bin: {aws} ec2 list-volumes-in-recycle-bin --volume-ids {resource_id} --region {region}",
            "  Not-found and empty results are eventually consistent, not proof of permanent deletion.",
        ]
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
        if args.rejected_launch_event and (not args.recover or not args.run):
            raise ValueError("Rejected launch reconciliation requires --run and --recover.")
        if args.retry_elbv2_tags:
            if not args.run:
                raise ValueError("ELBv2 tag retry requires --run.")
            manifest = manifests.load(root, args.run)
            pending = [item for item in manifest["resources"]
                       if item["type"] == "elb-v2" and item["status"] == "TAG_PENDING"]
            if len(pending) != 1 or not pending[0].get("id") or \
                    not isinstance(pending[0].get("pending_tags"), dict) or not pending[0]["pending_tags"]:
                raise ValueError("Exactly one tracked ELBv2 tag operation must be pending.")
            resource = pending[0]
            changes = resource["pending_tags"]
            print(f"Retry pending tags on {resource['id']} and its recorded listener: {', '.join(changes)}")
            print("This may overwrite concurrent tag changes; the two updates are not atomic.")
            if not confirm("Proceed"):
                print("Cancelled.")
                return 0
            session = create_session(args.profile, args.region, args.env_file)
            with manifests.locked(root):
                executor.retry_elbv2_tags(session, root, args.run, resource["id"], changes)
            print("Pending load balancer and listener tags verified.")
            return 0
        if args.recover:
            if not args.run:
                raise ValueError("Recovery requires --run.")
            manifests.load(root, args.run)
            if args.rejected_launch_event:
                print("Launch reconciliation uses best-effort checks; unobserved resources may still exist.")
                if not confirm("Accept this risk and inspect the rejected launch"):
                    print("Cancelled.")
                    return 0
            session = create_session(args.profile, args.region, args.env_file)
            with manifests.locked(root):
                if args.rejected_launch_event:
                    detail, unresolved = executor.reconcile_rejected_launch(
                        session, root, args.run, args.rejected_launch_event)
                    results = [detail]
                else:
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
                if resource["type"] == "elb-classic" and resource["status"] == "CREATING":
                    output += f" (planned name: {resource['name']}; outcome unknown)"
                if resource.get("managed_parent"):
                    output += f" (managed by {resource['managed_parent']})"
                if resource["status"] == "DELETE_PENDING":
                    if resource.get("delete_acknowledged") is True:
                        output += " (AWS acknowledged delete request; completion unconfirmed)"
                    else:
                        output += " (delete outcome unknown; manual investigation required)"
                if resource["status"] in ("ACTIVE", "FAILED") and \
                        isinstance(resource.get("delete_rejection"), dict) and \
                        resource["delete_rejection"].get("code") == "DependencyViolation":
                    output += " (delete rejected: resolve dependencies, then retry)"
                if resource["status"] == "BUNDLE_CLEANUP_PENDING":
                    output += " (parent not found; managed children require cleanup)"
                if resource["status"] == "DELETION_ASSUMED":
                    output += " (best-effort only; deletion unverified, charges may continue)"
                if resource["status"] == "CANCELLED" and \
                        isinstance(resource.get("launch_rejection"), dict) and \
                        resource["launch_rejection"].get("best_effort") is True:
                    output += " (rejected launch reconciled using best-effort absence checks)"
                volume_deletion = resource["type"] == "ec2-volume" and resource["status"] in (
                    "DELETE_PENDING", "DELETION_ASSUMED")
                if args.refresh and volume_deletion:
                    handler = executor.handler_for(resource["type"])
                    _, detail = handler.deletion_observation(
                        session, resource["id"], resource["creation_identity"])
                    output += f" ({detail})"
                if args.refresh and resource["id"] is not None and resource["status"] not in (
                        "DELETED", "DELETION_ASSUMED") and not volume_deletion:
                    handler = executor.handler_for(resource["type"])
                    output += " AWS_PRESENT" if handler.exists(session, resource["id"]) else " AWS_ABSENT"
                print(output)
                if resource["type"] == "ec2-instance" and isinstance(resource.get("children"), dict):
                    children = resource["children"]
                    print(f"  ENIs: {children.get('network_interfaces')}")
                    print(f"  EBS volumes: {children.get('volumes')}")
                if resource["status"] in ("DELETE_PENDING", "DELETION_ASSUMED"):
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
            if kind in registry.BLOCKED:
                raise ValueError(f"Resource type {kind} is blocked: {registry.BLOCKED[kind]}")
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
        bundle = None
        load_balancer_bundle = False
        asg_bundle = False
        if "asg" in kinds:
            if kinds != ["asg"] or args.depends_on or args.nat_public_network or args.confirm_nat_cost or \
                    args.accept_instance_risks:
                raise ValueError("Select exactly one ASG bundle without other types or dependencies.")
            if not args.ami_id or not re.fullmatch(r"ami-(?:[0-9a-f]{8}|[0-9a-f]{17})", args.ami_id) or \
                    not args.instance_type or not re.fullmatch(r"[a-z0-9]+\.[a-z0-9]+", args.instance_type) or \
                    not args.service_linked_role_arn:
                raise ValueError("Specify an approved --ami-id, --instance-type, and existing --service-linked-role-arn.")
            bundle = {"image_id": args.ami_id, "instance_type": args.instance_type,
                      "service_linked_role_arn": args.service_linked_role_arn, "accept_best_effort": True,
                      "accept_best_effort_cleanup": True}
            asg_bundle = True
        elif "ec2-instance" in kinds:
            if kinds != ["ec2-instance"] or args.depends_on or args.nat_public_network or \
                    args.confirm_nat_cost:
                raise ValueError("Select exactly one instance bundle without other resource types or dependencies.")
            if not args.ami_id or not re.fullmatch(r"ami-(?:[0-9a-f]{8}|[0-9a-f]{17})", args.ami_id) or \
                    not args.instance_type or not re.fullmatch(r"[a-z0-9]+\.[a-z0-9]+", args.instance_type):
                raise ValueError("Specify a valid approved --ami-id and --instance-type.")
            bundle = {"image_id": args.ami_id, "instance_type": args.instance_type}
            kinds = ["vpc", "subnet", "security-group", "ec2-instance"]
        elif args.ami_id or args.instance_type or args.accept_instance_risks:
            raise ValueError("Instance options require --types ec2-instance.")
        if (args.accept_asg_risks or args.accept_asg_cleanup_risks) and not asg_bundle:
            raise ValueError("ASG risk options require --types asg.")
        if args.service_linked_role_arn and not asg_bundle:
            raise ValueError("--service-linked-role-arn requires --types asg.")
        if "elb-v2" in kinds or "elb-classic" in kinds:
            classic = "elb-classic" in kinds
            selected_kind = "elb-classic" if classic else "elb-v2"
            if set(kinds) != {selected_kind} or args.depends_on or args.nat_public_network or \
                    args.confirm_nat_cost or args.ami_id or args.instance_type or args.accept_instance_risks:
                raise ValueError("Select one load balancer type per command with independent private network bundles.")
            if (classic and (args.lb_type or args.accept_elbv2_risks)) or \
                    (not classic and args.accept_classic_elb_risks):
                raise ValueError("Load balancer type and risk options must match the selected service.")
            lb_type = "classic" if classic else (args.lb_type or "application")
            if args.listener_port is None and not args.types:
                raw_port = input(f"{lb_type} listener port (0 cancels): ").strip()
                if raw_port == "0":
                    print("Cancelled.")
                    return 0
                if not raw_port.isdigit():
                    raise ValueError("Specify a valid listener port.")
                args.listener_port = int(raw_port)
            if args.listener_port is None or not 1 <= args.listener_port <= 65535:
                raise ValueError("Specify an explicit listener port from 1 to 65535.")
            bundle = {"listener_port": args.listener_port, "lb_type": lb_type,
                      "accept_best_effort": True}
            load_balancer_bundle = True
        elif args.listener_port is not None or args.lb_type or args.accept_elbv2_risks or \
                args.accept_classic_elb_risks:
            raise ValueError("Load balancer options require --types elb-classic or elb-v2.")
        internal_kinds = {"public-internet-gateway", "public-route-table",
                          "elb-v2-network-handler", "elb-v2-target-group", "asg-launch-template"}
        if internal_kinds.intersection(kinds):
            raise ValueError("Internal resources cannot be selected directly.")
        if args.nat_public_network:
            required = {"vpc", "subnet", "internet-gateway", "route-table", "eip", "nat-gateway"}
            if len(kinds) != len(required) or set(kinds) != required or args.depends_on:
                raise ValueError("--nat-public-network requires exactly one each of vpc, subnet, "
                                 "internet-gateway, route-table, eip and nat-gateway without --depends-on.")
            kinds = [("public-internet-gateway" if kind == "internet-gateway" else
                      "public-route-table" if kind == "route-table" else kind) for kind in kinds]
            edges = [
                "subnet=vpc", "public-internet-gateway=vpc",
                "public-route-table=vpc", "public-route-table=subnet",
                "public-route-table=public-internet-gateway",
                "nat-gateway=subnet", "nat-gateway=eip",
                "nat-gateway=public-internet-gateway", "nat-gateway=public-route-table",
            ]
        else:
            if "nat-gateway" in kinds:
                raise ValueError("A NAT gateway requires --nat-public-network and explicit networking selections.")
            if args.confirm_nat_cost:
                raise ValueError("--confirm-nat-cost requires --nat-public-network.")
            edges = (["subnet=vpc", "security-group=vpc", "ec2-instance=vpc",
                      "ec2-instance=subnet", "ec2-instance=security-group"]
                     if bundle and not asg_bundle and not load_balancer_bundle else args.depends_on)
        changes = tags.parse_changes(args.tag_values, []) if args.tag_values else {}
        if asg_bundle:
            plan = executor.asg_plan()
            kinds = [item.kind for item in plan]
        elif load_balancer_bundle:
            edges = []
            plan = executor.load_balancer_plan(len(kinds), bundle["lb_type"])
            kinds = [item.kind for item in plan]
        else:
            plan = executor.plan_for_types(kinds, edges)
        print(f"Create preview: {', '.join(item.kind for item in plan)}")
        if bundle:
            if asg_bundle:
                print(f"AMI: {bundle['image_id']}; instance type: {bundle['instance_type']}. "
                      "Min and desired capacity are zero; max capacity is one. No instances are launched.")
                print("ASG creation identity and name-based tag/delete checks are best-effort. "
                      "A concurrent replacement may cause adoption or mutation of another group.")
                if not args.dry_run and not args.accept_asg_risks and \
                        not confirm("Accept ASG identity and replacement risks"):
                    print("Cancelled.")
                    return 0
                print("Deletion uses spaced best-effort absence observations; the bundle remains unverified.")
                if not args.dry_run and not args.accept_asg_cleanup_risks and \
                        not confirm("Accept best-effort ASG bundle cleanup"):
                    print("Cancelled.")
                    return 0
            elif load_balancer_bundle:
                listener = ("HTTP fixed 404 response" if bundle["lb_type"] == "application" else
                            "TCP with no registered instances" if bundle["lb_type"] == "classic" else
                            "TCP forwarding to a managed empty target group")
                print(f"Internal {bundle['lb_type']} load balancer; listener port "
                      f"{bundle['listener_port']}: {listener}. No ingress, targets, internet gateway, "
                      "NAT gateway, or EIP is created. Load balancers incur ongoing charges.")
                service = "Classic ELB" if bundle["lb_type"] == "classic" else "ELBv2"
                accepted = args.accept_classic_elb_risks if bundle["lb_type"] == "classic" \
                    else args.accept_elbv2_risks
                print(f"{service} ownership and deletion checks are best-effort. Concurrent changes or "
                      "name collisions may result in mutation or deletion of another resource.")
                if not args.dry_run and not accepted and \
                        not confirm(f"Accept {service} ownership and deletion risks"):
                    print("Cancelled.")
                    return 0
            else:
                print(f"AMI: {bundle['image_id']}; instance type: {bundle['instance_type']}. "
                      "An instance, generated ENI, and EBS volumes incur charges.")
                print("Child ownership and cleanup are best-effort. An unrelated concurrent attachment "
                      "could be deleted, and unverified volumes may continue to incur charges.")
                if not args.dry_run and not args.accept_instance_risks and \
                        not confirm("Accept instance ownership and cleanup risks"):
                    print("Cancelled.")
                    return 0
        if "ec2-volume" in kinds:
            print("Each standalone volume is encrypted, 1 GiB gp3, in the first available "
                  "standard Availability Zone; storage charges apply.")
            print("Deletion checks are best-effort and cannot prove absence or prevent continued charges.")
        if "eip" in kinds:
            print("Elastic IP addresses incur charges. Release checks are not atomic; "
                  "a concurrent association could be disconnected.")
        for edge in edges:
            print(f"Dependency: {edge}")
        if "nat-gateway" in kinds:
            print("Public NAT gateway and Elastic IP charges continue until cleanup is complete.")
            print("A concurrently attached EIP could be disconnected during NAT deletion; "
                  "unknown outcomes require manual investigation and cleanup.")
            if not args.dry_run and not args.confirm_nat_cost and not confirm("Approve ongoing NAT costs"):
                print("Cancelled.")
                return 0
        if not args.dry_run and not args.yes and not confirm("Proceed"):
            print("Cancelled.")
            return 0
        session = create_session(args.profile, args.region, args.env_file)
        with manifests.locked(root):
            run_id = executor.create(session, root, kinds, changes, args.dry_run, plan=plan, bundle=bundle)
        print(f"Run completed: {run_id}" if run_id else "Dry run; no resources created.")
        return 0
    runs = manifests.inventory(root, args.run)
    if len(runs) != 1 and args.run:
        raise ValueError("Select exactly one run.")
    allowed_statuses = ("ACTIVE", "FAILED", "CLEANUP_READY", "BUNDLE_CLEANUP_PENDING") \
        if args.command == "delete" else ("ACTIVE",)
    candidates = []
    for run in runs:
        for resource in run["resources"]:
            if resource.get("managed_parent"):
                continue
            cleanup_instance = args.command == "delete" and resource["type"] == "ec2-instance" and \
                resource.get("status") in ("DELETION_ASSUMED", "CANCELLED") and any(
                    item.get("managed_parent") == resource.get("key") and
                    item.get("status") not in ("DELETED", "CANCELLED")
                    for item in run["resources"])
            cleanup_bundle = args.command == "delete" and resource.get("status") in ("DELETED", "CANCELLED") and any(
                item.get("managed_parent") == resource.get("key") and
                item.get("status") not in ("DELETED", "CANCELLED") and not (
                    resource["type"] == "asg" and executor.asg_child_cleanup_ready(item))
                for item in run["resources"])
            pending_asg = args.command == "delete" and resource["type"] == "asg" and \
                resource.get("status") == "DELETE_PENDING"
            if resource.get("status") in allowed_statuses or cleanup_instance or cleanup_bundle or pending_asg:
                candidates.append((run, resource))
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
    expanded = list(selected)
    for run, resource in selected:
        if not resource.get("managed_parent"):
            expanded.extend((run, item) for item in run["resources"]
                            if item.get("managed_parent") == resource.get("key") and
                            (item.get("status") in allowed_statuses or (
                                args.command == "delete" and (
                                    item.get("status") == "CLEANUP_READY" or
                                    resource["type"] == "asg" and item.get("status") == "DELETE_PENDING")
                            )) and (run, item) not in expanded)
    selected = expanded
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
    print(f"{args.command.capitalize()} preview: " + ", ".join(
        item["id"] or ("<instance not launched>" if item["type"] == "ec2-instance"
                       else "<not created>") for _, item in selected))
    if any(item["type"] == "elb-v2" for _, item in selected):
        print("ELBv2 ownership and deletion checks are best-effort; concurrent changes can affect other resources.")
    if any(item["type"] == "asg" for _, item in selected):
        print("ASG ownership checks are best-effort; a concurrent replacement can affect another group.")
        if args.command == "delete":
            print("Cleanup automatically waits for spaced absence observations, up to five minutes "
                  "per resource (normally at least ten minutes for the full bundle), and remains unverified.")
    if args.command == "delete" and any(executor.waits_for_load_balancer_cleanup(item) for _, item in selected):
        print("Load balancer cleanup may wait up to five minutes; deletion remains best-effort.")
    for _, item in selected:
        if args.command == "delete" and item["type"] == "ec2-instance" and \
                isinstance(item.get("launch_rejection"), dict) and \
                item["launch_rejection"].get("best_effort") is True:
            print("Instance absence is best-effort; unobserved resources may still exist.")
        if item["type"] == "ec2-instance" and isinstance(item.get("children"), dict):
            print(f"  Generated children: {item['children']}")
            if args.command == "delete":
                print("Attached EBS data will be permanently lost. Child absence remains unverified.")
    if args.command == "delete" and any(item["type"] == "ec2-volume" for _, item in selected):
        print("Deleting an EBS volume can permanently destroy its data.")
        print("Absence checks are best-effort; retained volumes may continue to incur charges.")
    if not args.dry_run and not args.yes and not confirm("Proceed"):
        print("Cancelled.")
        return 0
    session = create_session(args.profile, args.region, args.env_file)
    with manifests.locked(root):
        actionable = [item for _, item in selected if item.get("id") is not None and
                      item.get("status") != "DELETION_ASSUMED"]
        executor.change(session, root, selected[0][0], actionable,
                        args.command, changes, args.dry_run)
        updated = manifests.load(root, selected[0][0]["run_id"]) if (
            not args.dry_run and args.command == "delete" and
            any(item["type"] in ("elb-v2", "elb-classic") for _, item in selected)) else None
    if args.dry_run:
        print("Dry run; no resources changed.")
    elif any(item["type"] == "ec2-instance" and item["status"] == "DELETION_ASSUMED"
             for _, item in selected):
        print("Network cleanup complete; instance child deletion remains unverified.")
    elif args.command == "delete" and updated is not None and any(
            item["type"] in ("elb-v2", "elb-classic") and item["status"] == "DELETION_ASSUMED"
            for item in updated["resources"]):
        print("Bundle cleanup observed; deletion remains best-effort and charges may continue.")
    elif args.command == "delete" and any(item["type"] == "asg" for _, item in selected):
        print("ASG cleanup remains best-effort and deletion is unverified.")
    else:
        print("Operation complete.")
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
