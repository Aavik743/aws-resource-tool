"""Fail-closed lifecycle execution for registered handlers."""

import getpass
import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic, sleep

from botocore.exceptions import ClientError

from . import manifests, registry, route53_executor
from .auth import caller_identity
from .handlers.s3 import S3Handler
from .handlers.sns import SNSHandler
from .handlers.sqs import SQSHandler
from .handlers.nat_gateway import NatGatewayHandler
from .handlers.ec2_volume import VolumeHandler
from .handlers.ec2_instance import InstanceHandler, InstanceReceipt
from .handlers.asg import AutoScalingGroupHandler, LaunchTemplateHandler
from .handlers.elb_v2 import ApplicationLoadBalancerHandler, NetworkLoadBalancerHandler
from .handlers.elb_v2_target_group import TargetGroupHandler
from .handlers.elb_classic import ClassicLoadBalancerHandler
from .handlers.public_network import PublicInternetGatewayHandler, PublicRouteTableHandler
from .handlers.vpc import DhcpOptionsHandler
from .models import CreateSpec, CreatedResource, Dependency
from .safety import require_allowed_account
from .tags import parse_changes


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def guard(session) -> dict:
    identity = caller_identity(session)
    require_allowed_account(identity)
    return identity


def handler_for(kind: str):
    if kind in registry.BLOCKED:
        raise ValueError(f"Resource type {kind} is blocked: {registry.BLOCKED[kind]}")
    handler = registry.HANDLERS.get(kind)
    if handler is None:
        reason = registry.BLOCKED.get(kind, "Not implemented.")
        raise ValueError(f"Resource type {kind} is blocked: {reason}")
    return handler


def handler_for_resource(resource: dict):
    handler = handler_for(resource["type"])
    if resource["type"] == "elb-v2" and resource.get("bundle_config", {}).get("lb_type") == "network":
        return handler_for("elb-v2-network-handler")
    return handler


def ordered_plan(plan: list[CreateSpec]) -> list[CreateSpec]:
    """Validate and order only explicitly selected operations."""
    by_key = {item.key: item for item in plan}
    if len(by_key) != len(plan) or any(not item.key or not item.kind for item in plan):
        raise ValueError("Invalid or duplicate creation operation.")
    if any(len(set(item.dependencies)) != len(item.dependencies) or
           any(dep not in by_key for dep in item.dependencies) for item in plan):
        raise ValueError("Creation dependency is missing or duplicated.")
    remaining = list(plan)
    ordered = []
    completed: set[str] = set()
    while remaining:
        ready = [item for item in remaining if set(item.dependencies) <= completed]
        if not ready:
            raise ValueError("Creation dependency cycle detected.")
        for item in ready:
            ordered.append(item)
            completed.add(item.key)
            remaining.remove(item)
    return ordered


def plan_for_types(kinds: list[str], edges: list[str]) -> list[CreateSpec]:
    """Build an explicit plan; dependency flags are unambiguous per type."""
    if edges and len(set(kinds)) != len(kinds):
        raise ValueError("Dependencies require each selected type to occur once.")
    keys = [str(uuid.uuid4()) for _ in kinds]
    deps: dict[str, list[str]] = {key: [] for key in keys}
    for edge in edges:
        child, separator, parent = edge.partition("=")
        if not separator or child not in kinds or parent not in kinds:
            raise ValueError("Use --depends-on CHILD=PARENT with selected resource types.")
        deps[keys[kinds.index(child)]].append(keys[kinds.index(parent)])
    return ordered_plan([CreateSpec(key, kind, tuple(deps[key]))
                         for key, kind in zip(keys, kinds)])


def load_balancer_plan(quantity: int, lb_type: str = "application") -> list[CreateSpec]:
    """Expand each load balancer into its dedicated managed graph."""
    if not isinstance(quantity, int) or quantity < 1:
        raise ValueError("Load balancer quantity must be positive.")
    if lb_type not in ("application", "network", "classic"):
        raise ValueError("Load balancer type must be application, network or classic.")
    plan = []
    for _ in range(quantity):
        vpc = CreateSpec(str(uuid.uuid4()), "vpc")
        subnet_a = CreateSpec(str(uuid.uuid4()), "subnet", (vpc.key,))
        subnet_b = CreateSpec(str(uuid.uuid4()), "subnet", (vpc.key,))
        security_group = CreateSpec(str(uuid.uuid4()), "security-group", (vpc.key,))
        target_group = CreateSpec(str(uuid.uuid4()), "elb-v2-target-group", (vpc.key,)) \
            if lb_type == "network" else None
        dependencies = (vpc.key, subnet_a.key, subnet_b.key, security_group.key)
        if target_group is not None:
            dependencies += (target_group.key,)
        load_balancer = CreateSpec(
            str(uuid.uuid4()), "elb-classic" if lb_type == "classic" else "elb-v2", dependencies,
        )
        plan.extend((vpc, subnet_a, subnet_b, security_group))
        if target_group is not None:
            plan.append(target_group)
        plan.append(load_balancer)
    return ordered_plan(plan)


def asg_plan() -> list[CreateSpec]:
    vpc = CreateSpec(str(uuid.uuid4()), "vpc")
    subnet = CreateSpec(str(uuid.uuid4()), "subnet", (vpc.key,))
    group = CreateSpec(str(uuid.uuid4()), "security-group", (vpc.key,))
    template = CreateSpec(str(uuid.uuid4()), "asg-launch-template", (vpc.key, subnet.key, group.key))
    parent = CreateSpec(str(uuid.uuid4()), "asg", (vpc.key, subnet.key, group.key, template.key))
    return ordered_plan([vpc, subnet, group, template, parent])


def create(session, root: Path, kinds: list[str], user_tags: dict[str, str],
           dry_run: bool = False, *, plan: list[CreateSpec] | None = None,
           bundle: dict[str, str] | None = None) -> str | None:
    if not kinds:
        raise ValueError("Select at least one resource type.")
    from . import ecs_executor, eks_executor, lambda_executor, rds_executor
    if eks_executor.KIND in kinds:
        return eks_executor.create(session, root, kinds, user_tags, dry_run, plan, bundle)
    if "lambda" in kinds:
        return lambda_executor.create(session, root, kinds, user_tags, dry_run, plan, bundle)
    if lambda_executor.ROLE_KIND in kinds:
        raise ValueError("Managed Lambda roles cannot be created independently.")
    if any(kind in rds_executor.KINDS or kind == rds_executor.SUBNET_GROUP for kind in kinds):
        return rds_executor.create(session, root, kinds, user_tags, dry_run, plan, bundle)
    if any(kind in ecs_executor.KINDS for kind in kinds):
        return ecs_executor.create(session, root, kinds, user_tags, dry_run, plan, bundle)
    if user_tags:
        parse_changes([f"{key}={value}" for key, value in user_tags.items()], [])
    ordered = ordered_plan(plan if plan is not None else plan_for_types(kinds, []))
    if Counter(item.kind for item in ordered) != Counter(kinds):
        raise ValueError("Creation plan must match the selected resources.")
    instances = [item for item in ordered if item.kind == "ec2-instance"]
    asgs = [item for item in ordered if item.kind == "asg"]
    load_balancers = [item for item in ordered if item.kind in ("elb-v2", "elb-classic")]
    route53_parents = [item for item in ordered if item.kind in route53_executor.KINDS]
    plan_by_key = {item.key: item for item in ordered}
    if "elb-v2-network-handler" in kinds or \
            ("elb-v2-target-group" in kinds and not load_balancers) or \
            ("asg-launch-template" in kinds and not asgs):
        raise ValueError("Internal load balancer resources cannot be selected directly.")
    if asgs:
        if len(asgs) != 1 or Counter(kinds) != Counter(
                ["vpc", "subnet", "security-group", "asg-launch-template", "asg"]) or \
                not isinstance(bundle, dict) or set(bundle) != {
                    "image_id", "instance_type", "service_linked_role_arn", "accept_best_effort",
                    "accept_best_effort_cleanup"} or \
                bundle["accept_best_effort"] is not True or bundle["accept_best_effort_cleanup"] is not True or any(
                    not isinstance(bundle[key], str) or not bundle[key]
                    for key in ("image_id", "instance_type", "service_linked_role_arn")):
            raise ValueError("One ASG bundle requires an approved AMI, instance type, and identity risk acceptance.")
        instance_spec = asgs[0]
        if set(instance_spec.dependencies) != {item.key for item in ordered if item is not instance_spec}:
            raise ValueError("ASG bundle dependencies are incomplete.")
        plan_by_kind = {item.kind: item for item in ordered}
        vpc_key = plan_by_kind["vpc"].key
        subnet_key = plan_by_kind["subnet"].key
        group_key = plan_by_kind["security-group"].key
        if plan_by_kind["vpc"].dependencies or \
                plan_by_kind["subnet"].dependencies != (vpc_key,) or \
                plan_by_kind["security-group"].dependencies != (vpc_key,) or \
                plan_by_kind["asg-launch-template"].dependencies != (vpc_key, subnet_key, group_key):
            raise ValueError("ASG child dependency graph is invalid.")
        AutoScalingGroupHandler.role_name(bundle["service_linked_role_arn"])
    elif instances:
        if len(instances) != 1 or Counter(kinds) != Counter(
                ["vpc", "subnet", "security-group", "ec2-instance"]) or \
                not isinstance(bundle, dict) or set(bundle) != {"image_id", "instance_type"} or \
                any(not isinstance(value, str) or not value for value in bundle.values()):
            raise ValueError("One instance bundle requires an approved AMI and instance type.")
        instance_spec = instances[0]
        if set(instance_spec.dependencies) != {item.key for item in ordered if item is not instance_spec}:
            raise ValueError("Instance bundle dependencies are incomplete.")
    elif load_balancers:
        lb_type = bundle.get("lb_type") if isinstance(bundle, dict) else None
        parent_kind = "elb-classic" if lb_type == "classic" else "elb-v2"
        expected = {"vpc": len(load_balancers), "subnet": 2 * len(load_balancers),
                    "security-group": len(load_balancers), parent_kind: len(load_balancers)}
        if lb_type == "network":
            expected["elb-v2-target-group"] = len(load_balancers)
        if Counter(kinds) != Counter({
                **expected,
        }) or not isinstance(bundle, dict) or set(bundle) != {
                "listener_port", "lb_type", "accept_best_effort"} or \
                lb_type not in ("application", "network", "classic") or \
                bundle["accept_best_effort"] is not True or \
                type(bundle["listener_port"]) is not int or not 1 <= bundle["listener_port"] <= 65535:
            raise ValueError("Each load balancer requires dedicated networking and an explicit listener port.")
        plan_by_key = {item.key: item for item in ordered}
        assigned_children = set()
        for parent in load_balancers:
            children = [plan_by_key[key] for key in parent.dependencies]
            expected_children = ["vpc", "subnet", "subnet", "security-group"]
            if lb_type == "network":
                expected_children.append("elb-v2-target-group")
            if Counter(item.kind for item in children) != Counter(expected_children):
                raise ValueError("Each Application Load Balancer requires one VPC, two subnets, and one security group.")
            if assigned_children.intersection(parent.dependencies):
                raise ValueError("Application Load Balancer bundles cannot share dependencies.")
            assigned_children.update(parent.dependencies)
            vpc = next(item for item in children if item.kind == "vpc")
            if any(item.dependencies != (vpc.key,) for item in children if item.kind != "vpc"):
                raise ValueError("Load balancer subnets and security group must use their dedicated VPC.")
        if assigned_children != {
                item.key for item in ordered if item.kind in (
                    "vpc", "subnet", "security-group", "elb-v2-target-group")}:
            raise ValueError("Every load balancer networking resource must belong to one parent bundle.")
    elif route53_parents:
        parent = route53_parents[0]
        if len(route53_parents) != 1 or bundle is None:
            raise ValueError("Each Route 53 create requires exactly one configured resource.")
        bundle = route53_executor.validate_config(parent.kind, bundle)
        if parent.kind == "route53-hosted-zone":
            expected_kinds = Counter(("vpc", parent.kind))
            children = [plan_by_key[key] for key in parent.dependencies]
            if Counter(item.kind for item in ordered) != expected_kinds or \
                    len(children) != 1 or children[0].kind != "vpc" or \
                    children[0].dependencies:
                raise ValueError("Hosted-zone bundle must contain one dedicated VPC.")
        elif parent.kind == "route53-health-check":
            if Counter(item.kind for item in ordered) != Counter((parent.kind,)) or parent.dependencies:
                raise ValueError("Health checks cannot have managed dependencies.")
        else:
            children = [plan_by_key[key] for key in parent.dependencies]
            expected_children = Counter(("vpc", "subnet", "subnet",
                                         route53_executor.SECURITY_GROUP_KIND))
            if Counter(item.kind for item in ordered) != expected_children + Counter((parent.kind,)) or \
                    Counter(item.kind for item in children) != expected_children:
                raise ValueError("Resolver endpoint bundle requires its dedicated VPC, two subnets, "
                                 "and security group.")
            vpc = next(item for item in children if item.kind == "vpc")
            if vpc.dependencies or any(item.dependencies != (vpc.key,)
                                       for item in children if item is not vpc):
                raise ValueError("Resolver endpoint children must use their dedicated VPC.")
            if len({item.key for item in children}) != len(children):
                raise ValueError("Resolver endpoint dependencies cannot be shared.")
            group = next(item for item in children
                         if item.kind == route53_executor.SECURITY_GROUP_KIND)
            if group.dependencies != (vpc.key,):
                raise ValueError("Resolver security group must use its dedicated VPC.")
    elif bundle is not None:
        raise ValueError("AMI settings are only valid for an instance bundle.")
    for kind in kinds:
        if kind in registry.BLOCKED:
            raise ValueError(f"Resource type {kind} is blocked: {registry.BLOCKED[kind]}")
        handler_for(kind)
    for item in ordered:
        planned_handler = handler_for("elb-v2-network-handler") \
            if item.kind == "elb-v2" and load_balancers and lb_type == "network" else handler_for(item.kind)
        validate = getattr(planned_handler, "validate_plan_dependencies", None)
        if validate is not None:
            validate([plan_by_key[key].kind for key in item.dependencies])
    identity = guard(session)
    print(f"Account: {identity['Account']}\nARN: {identity['Arn']}\nRegion: {session.region_name}")
    if dry_run:
        return None
    if asgs:
        handler_for("asg").verify_role(session, bundle["service_linked_role_arn"])
    image = handler_for("ec2-instance").image(session, bundle["image_id"]) if instances or asgs else None
    zone = handler_for("ec2-instance").availability_zone(session, bundle["instance_type"]) if instances or asgs else None
    load_balancer_zones = ApplicationLoadBalancerHandler.availability_zones(session) \
        if load_balancers else None
    resolver_zones = ApplicationLoadBalancerHandler.availability_zones(session) \
        if route53_parents and route53_parents[0].kind == "route53-resolver-endpoint" else None
    if zone:
        print(f"Instance Availability Zone: {zone}")
    if load_balancer_zones:
        print(f"Load Balancer Availability Zones: {', '.join(load_balancer_zones)}")
    if resolver_zones:
        print(f"Resolver Availability Zones: {', '.join(resolver_zones[:2])}")
    run_id = str(uuid.uuid4())
    owner = {"team": "omnitrix", "managed-by": "aws-resource-tool",
             "created-by": getpass.getuser(), "run-id": run_id}
    manifest = {"run_id": run_id, "account": identity["Account"],
                "region": session.region_name, "caller_arn": identity["Arn"],
                "created_at": now(), "resources": []}
    load_balancer_children = {}
    route53_children = {}
    route53_subnet_ordinals = {}
    subnet_ordinals = {}
    for parent in load_balancers:
        for key in parent.dependencies:
            load_balancer_children[key] = parent.key
        subnets = [key for key in parent.dependencies if plan_by_key[key].kind == "subnet"]
        for ordinal, key in enumerate(subnets):
            subnet_ordinals[key] = ordinal
    for parent in route53_parents:
        for key in parent.dependencies:
            route53_children[key] = parent.key
        if parent.kind == "route53-resolver-endpoint":
            subnets = [key for key in parent.dependencies if plan_by_key[key].kind == "subnet"]
            for ordinal, key in enumerate(subnets):
                route53_subnet_ordinals[key] = ordinal
    for item in ordered:
        record = {
            "key": item.key, "id": None, "name": f"aws-resource-{uuid.uuid4()}",
            "type": item.kind, "status": "PLANNED", "created": False,
            "dependencies": list(item.dependencies), "ownership_tags": owner.copy(),
            "created_at": now(),
        }
        if item.kind == "elb-classic":
            record["name"] = f"cl{uuid.uuid4().hex[:30]}"
        if instances or asgs:
            if item is instance_spec:
                record["bundle_config"] = bundle.copy()
                if instances:
                    record["best_effort_child_ownership"] = True
                    record["best_effort_child_cleanup"] = True
            else:
                record["managed_parent"] = instance_spec.key
                if item.kind == "subnet":
                    record["availability_zone"] = zone
        elif load_balancers:
            if item in load_balancers:
                record["bundle_config"] = bundle.copy()
            elif item.key in load_balancer_children:
                record["managed_parent"] = load_balancer_children[item.key]
                if item.kind == "subnet":
                    ordinal = subnet_ordinals[item.key]
                    record["availability_zone"] = load_balancer_zones[ordinal]
                    record["cidr_block"] = f"10.0.{ordinal + 1}.0/24"
        elif route53_parents:
            if item in route53_parents:
                record["bundle_config"] = bundle.copy()
            elif item.key in route53_children:
                record["managed_parent"] = route53_children[item.key]
                if item.kind == "subnet":
                    ordinal = route53_subnet_ordinals[item.key]
                    record["availability_zone"] = resolver_zones[ordinal]
                    record["cidr_block"] = f"10.0.{ordinal + 1}.0/24"
                elif item.kind == route53_executor.SECURITY_GROUP_KIND:
                    record["resolver_source_cidrs"] = bundle["source_cidrs"]
        manifest["resources"].append(record)
    manifests.save(root, manifest)
    print(f"Run ID: {run_id}")
    by_key = {record["key"]: record for record in manifest["resources"]}
    for record in manifest["resources"]:
        if any(by_key[key]["status"] != "ACTIVE" for key in record["dependencies"]):
            raise ValueError("A creation prerequisite is not verified active.")
        for key in record["dependencies"]:
            verify(session, manifest, by_key[key])
        dependencies = {key: Dependency(by_key[key]["type"], by_key[key]["id"])
                        for key in record["dependencies"]}
        guard(session)
        record["status"] = "CREATING"
        manifests.save(root, manifest)
        handler = handler_for_resource(record)
        if isinstance(handler, InstanceHandler):
            try:
                receipt = handler.launch(session, record["name"], {**user_tags, **owner}, dependencies,
                                         image, bundle["instance_type"])
            except ClientError as exc:
                metadata = exc.response.get("ResponseMetadata", {})
                if exc.operation_name == "RunInstances" and \
                        exc.response.get("Error", {}).get("Code") == "Unsupported" and \
                        metadata.get("HTTPStatusCode") == 400 and \
                        isinstance(metadata.get("RequestId"), str) and metadata["RequestId"]:
                    record["status"] = "CANCELLED"
                    record["launch_rejection"] = {"code": "Unsupported", "request_id": metadata["RequestId"]}
                    manifests.save(root, manifest)
                raise
        elif isinstance(handler, LaunchTemplateHandler):
            receipt = handler.create_for_bundle(
                session, record["name"], {**user_tags, **owner}, dependencies,
                image, bundle["instance_type"])
        elif isinstance(handler, AutoScalingGroupHandler):
            receipt = handler.create_for_bundle(
                session, record["name"], {**user_tags, **owner}, dependencies,
                bundle["service_linked_role_arn"])
        elif isinstance(handler, ClassicLoadBalancerHandler):
            receipt = handler.create_with_port(
                session, record["name"], {**user_tags, **owner}, dependencies,
                record["bundle_config"]["listener_port"],
            )
        elif isinstance(handler, TargetGroupHandler):
            receipt = handler.create_for_listener(
                session, record["name"], {**user_tags, **owner}, dependencies,
                by_key[record["managed_parent"]]["bundle_config"]["listener_port"],
            )
        elif route53_parents and record["type"] == route53_executor.SECURITY_GROUP_KIND:
            receipt = handler.create_for_resolver(
                session, record["name"], {**user_tags, **owner}, dependencies,
                record["resolver_source_cidrs"],
            )
        elif route53_parents and record["type"] in route53_executor.KINDS:
            receipt = handler.create_configured(
                session, record["name"], {**user_tags, **owner, "Name": record["name"]},
                dependencies, record["bundle_config"], record["key"],
            )
        elif (instances or asgs or load_balancers or
              route53_parents and route53_parents[0].kind == "route53-resolver-endpoint") and \
                record["type"] == "subnet" and \
                "availability_zone" in record:
            arguments = (session, record["name"], {**user_tags, **owner}, dependencies,
                         record["availability_zone"])
            if load_balancers or route53_parents:
                receipt = handler.create_in_zone(*arguments, record["cidr_block"])
            else:
                receipt = handler.create_in_zone(*arguments)
        else:
            receipt = handler.create(session, record["name"], {**user_tags, **owner}, dependencies)
        if not isinstance(receipt, (CreatedResource, InstanceReceipt)) or \
                not isinstance(receipt.resource_id, str) or not receipt.resource_id:
            raise ValueError("Create returned no reliable identity; outcome remains uncertain.")
        if any(other["id"] == receipt.resource_id for other in manifest["resources"] if other is not record):
            record["reported_id"] = receipt.resource_id
            manifests.save(root, manifest)
            raise ValueError("Create returned a duplicate ID; outcome remains uncertain.")
        record["id"] = receipt.resource_id
        valid_identity = isinstance(receipt.identity, str) and bool(receipt.identity)
        if valid_identity:
            record["creation_identity"] = receipt.identity
        record["created"] = valid_identity
        record["status"] = "UNVERIFIED"
        if isinstance(receipt, InstanceReceipt):
            record["launch_children"] = receipt.generated
        manifests.save(root, manifest)
        if not valid_identity:
            raise ValueError("Create returned an ID without creation evidence; manual investigation required.")
        if isinstance(handler, ClassicLoadBalancerHandler):
            guard(session)
            record["creation_identity"] = handler.capture_identity(
                session, record["id"], record["creation_identity"])
            manifests.save(root, manifest)
        if isinstance(handler, AutoScalingGroupHandler):
            guard(session)
            record["creation_identity"] = handler.capture_identity(
                session, record["id"], record["creation_identity"])
            manifests.save(root, manifest)
        if (instances or asgs or route53_parents and
                route53_parents[0].kind == "route53-resolver-endpoint") and record["type"] == "subnet":
            handler.verify_zone(session, record["id"], record["availability_zone"])
        if isinstance(handler, ApplicationLoadBalancerHandler):
            verify(session, manifest, record, statuses=("UNVERIFIED",), initializing=True)
            for key in record["dependencies"]:
                verify(session, manifest, by_key[key])

            def checkpoint(listener_status: str, new_identity: str) -> None:
                guard(session)
                record["listener_status"] = listener_status
                record["creation_identity"] = new_identity
                manifests.save(root, manifest)

            try:
                arguments = (session, record["id"], record["creation_identity"],
                             record["bundle_config"]["listener_port"], {**user_tags, **owner}, checkpoint)
                if isinstance(handler, NetworkLoadBalancerHandler):
                    target_group = next(item.resource_id for item in dependencies.values()
                                        if item.kind == "elb-v2-target-group")
                    handler.initialize_bundle(*arguments, target_group)
                else:
                    handler.initialize_bundle(*arguments)
            except ClientError as exc:
                metadata = exc.response.get("ResponseMetadata", {})
                status_code = metadata.get("HTTPStatusCode")
                request_id = metadata.get("RequestId")
                if exc.operation_name == "CreateListener" and \
                        isinstance(status_code, int) and 400 <= status_code < 500 and \
                        isinstance(request_id, str) and request_id:
                    record["listener_status"] = "REJECTED"
                    record["listener_failure"] = {
                        "code": exc.response.get("Error", {}).get("Code", "unknown"),
                        "request_id": request_id,
                    }
                    record["status"] = "FAILED"
                    manifests.save(root, manifest)
                raise
            record["listener_status"] = "VERIFIED"
            manifests.save(root, manifest)
        if isinstance(handler, InstanceHandler):
            discover_instance(session, root, manifest, record, handler)
        if isinstance(handler, (PublicInternetGatewayHandler, PublicRouteTableHandler)):
            verify(session, manifest, record, statuses=("UNVERIFIED",), initializing=True)
            for key in record["dependencies"]:
                verify(session, manifest, by_key[key])

            def checkpoint(status: str, new_identity: str | None = None) -> None:
                guard(session)
                if status.endswith("_PENDING"):
                    actual = handler.read_tags(session, record["id"])
                    if any(actual.get(key) != value for key, value in record["ownership_tags"].items()):
                        raise ValueError("Ownership changed during public-network initialization.")
                    for key in record["dependencies"]:
                        verify(session, manifest, by_key[key])
                if new_identity is not None:
                    record["creation_identity"] = new_identity
                record["status"] = status
                manifests.save(root, manifest)

            handler.initialize_public(session, record["id"], record["creation_identity"],
                                      dependencies, checkpoint)
            record["initialized"] = True
            record["status"] = "UNVERIFIED"
            manifests.save(root, manifest)
        initialize = getattr(handler, "initialize", None)
        if initialize is not None:
            guard(session)
            if isinstance(handler, DhcpOptionsHandler):
                verify(session, manifest, record, statuses=("UNVERIFIED",))
                for key in record["dependencies"]:
                    verify(session, manifest, by_key[key])
                record["status"] = "ASSOCIATE_PENDING"
                manifests.save(root, manifest)
            initialize(session, record["id"], record["creation_identity"], dependencies)
            record["initialized"] = True
            record["status"] = "UNVERIFIED"
            manifests.save(root, manifest)
        if isinstance(handler, S3Handler):
            guard(session)
            handler.configure_public_access(session, record["id"])
            guard(session)
            handler.initialize_tags(session, record["id"], {**user_tags, **owner})
        elif isinstance(handler, (SQSHandler, SNSHandler)):
            if isinstance(handler, SQSHandler):
                record["creation_identity"] = handler.creation_identity(
                    session, record["id"], record["creation_identity"])
                manifests.save(root, manifest)
            guard(session)
            handler.initialize_tags(session, record["id"], record["creation_identity"],
                                    {**user_tags, **owner})
        elif route53_parents and record["type"] in (
                "route53-hosted-zone", "route53-health-check"):
            guard(session)
            handler.initialize_tags(
                session, record["id"], {**user_tags, **owner, "Name": record["name"]})
        verify(session, manifest, record, statuses=("UNVERIFIED",))
        if isinstance(handler, VolumeHandler):
            state = handler.state(session, record["id"])
            if state != "available":
                raise ValueError(f"EBS volume provisioning is {state}; use status --recover.")
        if isinstance(handler, NatGatewayHandler):
            state = handler.state(session, record["id"])
            if state == "failed":
                record["status"] = "FAILED"
                manifests.save(root, manifest)
                raise ValueError("NAT gateway provisioning failed; delete the tracked run.")
            if state != "available":
                raise ValueError("NAT gateway provisioning is pending; use status --recover.")
        if isinstance(handler, ApplicationLoadBalancerHandler):
            state = handler.state(session, record["id"])
            if state != "active":
                raise ValueError(f"Application Load Balancer provisioning is {state}; use status --recover.")
        record["status"] = "ACTIVE"
        manifests.save(root, manifest)
    return run_id


def discover_instance(session, root: Path, manifest: dict, resource: dict,
                      handler: InstanceHandler) -> None:
    if resource.get("best_effort_child_ownership") is not True:
        raise ValueError("Instance child ownership acceptance is missing.")
    verify(session, manifest, resource, statuses=("UNVERIFIED",))

    def checkpoint(children: dict) -> None:
        resource["observed_children"] = children
        manifests.save(root, manifest)

    children = handler.discover(session, resource["id"], resource["creation_identity"],
                                resource["ownership_tags"], resource["launch_children"],
                                checkpoint, allow_missing_receipt=True)
    resource["children"] = children
    manifests.save(root, manifest)


def verify(session, manifest: dict, resource: dict, *, statuses: tuple[str, ...] = ("ACTIVE",),
           initializing: bool = False):
    if manifest.get("account") != guard(session).get("Account"):
        raise ValueError("Manifest account does not match the caller.")
    if manifest.get("region") != session.region_name:
        raise ValueError("Manifest region does not match the selected region.")
    if resource.get("created") is not True or resource.get("status") not in statuses:
        raise ValueError("Resource is not verified active and tool-created.")
    if resource["type"] in ("elb-v2", "elb-classic") and (
            not isinstance(resource.get("bundle_config"), dict) or
            resource["bundle_config"].get("accept_best_effort") is not True):
        raise ValueError("Load balancer best-effort ownership risk acceptance is missing.")
    if resource["type"] == "asg" and (
            not isinstance(resource.get("bundle_config"), dict) or
            resource["bundle_config"].get("accept_best_effort") is not True):
        raise ValueError("ASG identity risk acceptance is missing.")
    if resource["type"] in ("ecs-cluster", "ecs-task-definition", "ecs-service") and (
            not isinstance(resource.get("bundle_config"), dict) or
            resource["bundle_config"].get("accept_best_effort") is not True or
            resource["bundle_config"].get("accept_best_effort_cleanup") is not True):
        raise ValueError("ECS identity and cleanup risk acceptance is missing.")
    if resource["type"] == "lambda" and (
            not isinstance(resource.get("bundle_config"), dict) or
            resource["bundle_config"].get("accept_identity_risks") is not True or
            resource["bundle_config"].get("accept_cleanup_risks") is not True):
        raise ValueError("Lambda identity and cleanup risk acceptance is missing.")
    if not resource.get("id") or not resource.get("creation_identity"):
        raise ValueError("Creation evidence is missing.")
    owner = resource.get("ownership_tags")
    if not isinstance(owner, dict) or owner.get("run-id") != manifest["run_id"] or \
            owner.get("team") != "omnitrix" or owner.get("managed-by") != "aws-resource-tool" or \
            not owner.get("created-by") or resource.get("base") is not None or \
            any(key in owner for key in ("aws-resource-base",)):
        raise ValueError("Resource ownership evidence is missing.")
    handler = handler_for_resource(resource)
    if not handler.exists(session, resource["id"]):
        raise ValueError("Tracked resource was not found; ownership could not be verified.")
    if resource["status"] == "CLEANUP_READY" or (
            resource["status"] == "DELETE_PENDING" and resource.get("public_cleanup_prepared") is True):
        if not isinstance(handler, (PublicInternetGatewayHandler, PublicRouteTableHandler)):
            raise ValueError("Partial cleanup state is invalid for this resource.")
        if isinstance(handler, PublicRouteTableHandler):
            matcher = lambda session, resource_id, identity: handler.matches_cleanup_identity(
                session, resource_id, identity, resource.get("cleanup_route_acknowledged") is True,
                resource.get("cleanup_disassociation_acknowledged") is True
            )
        else:
            matcher = handler.matches_cleanup_identity
    elif resource["status"] == "DELETE_PENDING" and callable(
            getattr(handler, "matches_deletion_identity", None)) and (
                resource.get("delete_acknowledged") is True or
                resource["type"] in route53_executor.KINDS):
        matcher = handler.matches_deletion_identity
    else:
        matcher = handler.matches_creation_identity if initializing else handler.matches_identity
    if not matcher(session, resource["id"], resource["creation_identity"]):
        raise ValueError("Tracked resource identity has changed.")
    if isinstance(handler, TargetGroupHandler):
        parents = [item for item in manifest["resources"] if item.get("key") == resource.get("managed_parent")]
        if len(parents) != 1 or parents[0]["type"] != "elb-v2" or \
                not handler.unshared(session, resource["id"], parents[0].get("id")):
            raise ValueError("Target group associations could not be verified.")
    if resource["type"] == "subnet" and "availability_zone" in resource:
        handler.verify_zone(session, resource["id"], resource["availability_zone"])
    actual = handler.read_tags(session, resource["id"])
    if any(actual.get(k) != v for k, v in owner.items()):
        raise ValueError("Resource ownership could not be verified.")
    return handler


def public_cleanup_ready(session, root: Path, manifest: dict, resource: dict) -> None:
    candidate = dict(resource)
    if candidate["status"] == "PUBLIC_DISASSOC_ACK":
        candidate["cleanup_route_acknowledged"] = True
        candidate["cleanup_disassociation_acknowledged"] = True
    elif candidate["status"] != "PUBLIC_DETACH_ACK":
        raise ValueError("Public-network cleanup acknowledgement is invalid.")
    candidate["status"] = "CLEANUP_READY"
    verify(session, manifest, candidate, statuses=("CLEANUP_READY",))
    resource.update(candidate)
    manifests.save(root, manifest)


def observe_volume_deletion(session, root: Path, manifest: dict, resource: dict,
                            handler: VolumeHandler) -> tuple[str, bool]:
    """Record spaced absence observations without claiming verified deletion."""
    absent, detail = handler.deletion_observation(session, resource["id"], resource["creation_identity"])
    if not absent:
        resource["status"] = "DELETE_PENDING"
        resource.pop("absence_first_at", None)
        resource.pop("absence_last_at", None)
        resource.pop("absence_observations", None)
        manifests.save(root, manifest)
        return detail, True
    observed_at = datetime.fromisoformat(now())
    first_value = resource.get("absence_first_at")
    last_value = resource.get("absence_last_at")
    count = resource.get("absence_observations", 0)
    if first_value is None and last_value is None and count == 0:
        first = observed_at
        last = observed_at
        count = 1
    else:
        if not isinstance(first_value, str) or not isinstance(last_value, str) or \
                not isinstance(count, int) or count < 1:
            raise ValueError("Invalid volume deletion observation checkpoint.")
        first = datetime.fromisoformat(first_value)
        last = datetime.fromisoformat(last_value)
        if first.utcoffset() is None or last.utcoffset() is None or \
                observed_at < last or last < first:
            raise ValueError("Invalid volume deletion observation timestamps.")
        if (observed_at - last).total_seconds() >= 60:
            last = observed_at
            count += 1
    resource["absence_first_at"] = first.isoformat()
    resource["absence_last_at"] = last.isoformat()
    resource["absence_observations"] = count
    if count >= 3 and (last - first).total_seconds() >= 120:
        resource["status"] = "DELETION_ASSUMED"
        detail = "best-effort absence observed; deletion remains unverified and charges may continue"
    else:
        detail = f"{detail}; {count}/3 spaced observations recorded"
    manifests.save(root, manifest)
    return detail, True


def reconcile_rejected_launch(session, root: Path, run_id: str, event_id: str) -> tuple[str, bool]:
    """Reconcile a recorded CloudTrail rejection using best-effort absence checks."""
    try:
        if str(uuid.UUID(event_id)) != event_id:
            raise ValueError
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid CloudTrail event ID is required.") from exc
    manifest = manifests.load(root, run_id)
    if guard(session).get("Account") != manifest.get("account") or session.region_name != manifest.get("region"):
        raise ValueError("Manifest account or region does not match the caller.")
    parents = [item for item in manifest["resources"] if item.get("type") == "ec2-instance"]
    if len(parents) != 1:
        raise ValueError("Exactly one tracked instance is required.")
    parent = parents[0]
    if parent.get("status") != "CREATING" or parent.get("id") is not None or parent.get("created") is not False:
        raise ValueError("Instance launch is not in the expected uncertain state.")
    children = [item for item in manifest["resources"] if item.get("managed_parent") == parent.get("key")]
    if Counter(item.get("type") for item in children) != Counter(["vpc", "subnet", "security-group"]) or \
            set(parent.get("dependencies", [])) != {item.get("key") for item in children}:
        raise ValueError("Instance network dependencies are incomplete.")
    for child in children:
        verify(session, manifest, child)
    config = parent.get("bundle_config")
    if not isinstance(config, dict) or set(config) != {"image_id", "instance_type"} or \
            not isinstance(parent.get("name"), str):
        raise ValueError("Instance launch evidence is incomplete.")
    try:
        created_at = datetime.fromisoformat(manifest["created_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Manifest creation timestamp is invalid.") from exc
    if created_at.utcoffset() is None:
        raise ValueError("Manifest creation timestamp is invalid.")

    trail = session.client("cloudtrail")
    response = trail.lookup_events(LookupAttributes=[{"AttributeKey": "EventId", "AttributeValue": event_id}])
    events = response.get("Events")
    if response.get("NextToken") or not isinstance(events, list) or len(events) != 1 or \
            not isinstance(events[0], dict) or events[0].get("EventId") != event_id:
        raise ValueError("CloudTrail rejection evidence is incomplete.")
    try:
        event = json.loads(events[0]["CloudTrailEvent"])
        request = event["requestParameters"]
        event_time = datetime.fromisoformat(event["eventTime"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("CloudTrail rejection evidence is invalid.") from exc
    if not isinstance(event, dict) or not isinstance(request, dict) or event_time.utcoffset() is None or \
            event_time < created_at.replace(microsecond=0) or event.get("eventID") != event_id or \
            event.get("eventName") != "RunInstances" or event.get("eventSource") != "ec2.amazonaws.com" or \
            event.get("awsRegion") != manifest["region"] or event.get("recipientAccountId") != manifest["account"] or \
            not isinstance(event.get("userIdentity"), dict) or \
            event["userIdentity"].get("arn") != manifest["caller_arn"] or \
            event.get("errorCode") != "Client.Unsupported" or request.get("clientToken") != parent["name"] or \
            request.get("instanceType") != config["instance_type"] or request.get("instancesSet") != {
                "items": [{"imageId": config["image_id"], "minCount": 1, "maxCount": 1}]}:
        raise ValueError("CloudTrail rejection does not match the tracked launch.")

    token = None
    seen = set()
    found = False
    for _ in range(1000):
        params = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "RunInstances"}],
                  "StartTime": created_at.replace(microsecond=0)}
        if token is not None:
            params["NextToken"] = token
        page = trail.lookup_events(**params)
        entries = page.get("Events")
        if not isinstance(entries, list):
            raise ValueError("CloudTrail launch history is incomplete.")
        for entry in entries:
            try:
                details = json.loads(entry["CloudTrailEvent"])
                request_details = details["requestParameters"]
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("CloudTrail launch history is incomplete.") from exc
            if not isinstance(request_details, dict):
                raise ValueError("CloudTrail launch history is incomplete.")
            if request_details.get("clientToken") == parent["name"]:
                if details.get("eventID") != event_id:
                    raise ValueError("Another launch attempt used the tracked client token.")
                found = True
        token = page.get("NextToken")
        if token is None:
            break
        if not isinstance(token, str) or not token or token in seen:
            raise ValueError("CloudTrail pagination is invalid.")
        seen.add(token)
    else:
        raise ValueError("CloudTrail launch history exceeded the page limit.")
    if not found:
        raise ValueError("CloudTrail launch history does not yet include the rejection.")

    client = InstanceHandler.client(session)
    vpc = next(item["id"] for item in children if item["type"] == "vpc")
    checks = [
        (client.describe_instances(Filters=[{"Name": "client-token", "Values": [parent["name"]]}]), "Reservations"),
        (client.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [vpc]}]), "NetworkInterfaces"),
        (client.describe_volumes(Filters=[{"Name": "tag:run-id", "Values": [run_id]}]), "Volumes"),
    ]
    for response, key in checks:
        items = response.get(key)
        if not isinstance(items, list) or response.get("NextToken"):
            raise ValueError("Related resources listing is incomplete; launch remains uncertain.")
        if items:
            parent.pop("rejection_observations", None)
            parent.pop("rejection_first_at", None)
            parent.pop("rejection_last_at", None)
            parent.pop("rejection_event_id", None)
            manifests.save(root, manifest)
            raise ValueError("Related resources observed; launch remains uncertain.")

    observed_at = datetime.fromisoformat(now())
    first_value, last_value = parent.get("rejection_first_at"), parent.get("rejection_last_at")
    count = parent.get("rejection_observations", 0)
    if first_value is None and last_value is None and count == 0:
        first = last = observed_at
        count = 1
    else:
        if parent.get("rejection_event_id") != event_id or not isinstance(first_value, str) or \
                not isinstance(last_value, str) or not isinstance(count, int) or count < 1:
            raise ValueError("Rejected launch observation checkpoint is invalid.")
        first, last = datetime.fromisoformat(first_value), datetime.fromisoformat(last_value)
        if first.utcoffset() is None or last.utcoffset() is None or observed_at < last or last < first:
            raise ValueError("Rejected launch observation timestamps are invalid.")
        if (observed_at - last).total_seconds() >= 60:
            last = observed_at
            count += 1
    parent.update(rejection_event_id=event_id, rejection_first_at=first.isoformat(),
                  rejection_last_at=last.isoformat(), rejection_observations=count)
    if count >= 3 and (last - first).total_seconds() >= 120:
        parent["status"] = "CANCELLED"
        parent["launch_rejection"] = {"event_id": event_id, "code": "Unsupported", "best_effort": True}
        detail = "rejected launch reconciled; ready for network cleanup; absence remains unverified"
        unresolved = False
    else:
        detail = f"rejected launch observed; {count}/3 spaced absence observations recorded"
        unresolved = True
    manifests.save(root, manifest)
    return detail, unresolved


def check_instance_children(session, root: Path, manifest: dict, resource: dict,
                            handler: InstanceHandler) -> None:
    children = resource.get("children")
    if not isinstance(children, dict) or resource.get("best_effort_child_ownership") is not True:
        raise ValueError("Instance child ownership evidence is missing.")

    def checkpoint(observed: dict) -> None:
        resource["observed_children"] = observed
        manifests.save(root, manifest)

    observed = handler.discover(session, resource["id"], resource["creation_identity"],
                                resource["ownership_tags"], resource["launch_children"],
                                checkpoint, allow_missing_receipt=True)
    if any(observed.get(key) != children.get(key) for key in
           ("network_interfaces", "volumes", "network_interface_delete_on_termination",
            "missing_receipt_evidence")):
        raise ValueError("Instance generated children changed.")


def instance_tags_match(session, resource: dict, handler: InstanceHandler,
                        changes: dict[str, str | None]) -> bool:
    all_tags = [handler.read_tags(session, resource["id"])]
    all_tags.extend(handler.child_tags(session, resource["children"]).values())
    return all(
        all((key not in actual if value is None else actual.get(key) == value)
            for key, value in changes.items()) and
        all(actual.get(key) == value for key, value in resource["ownership_tags"].items())
        for actual in all_tags
    )


def observe_instance_deletion(session, root: Path, manifest: dict, resource: dict,
                              handler: InstanceHandler) -> str:
    if resource.get("best_effort_child_cleanup") is not True:
        raise ValueError("Instance child cleanup acceptance is missing.")
    absent, detail = handler.deletion_observation(
        session, resource["id"], resource["creation_identity"], resource.get("children"))
    if not absent:
        resource["status"] = "DELETE_PENDING"
        for key in ("absence_first_at", "absence_last_at", "absence_observations"):
            resource.pop(key, None)
        manifests.save(root, manifest)
        return detail
    observed_at = datetime.fromisoformat(now())
    first_value, last_value = resource.get("absence_first_at"), resource.get("absence_last_at")
    count = resource.get("absence_observations", 0)
    if first_value is None and last_value is None and count == 0:
        first = last = observed_at
        count = 1
    else:
        if not isinstance(first_value, str) or not isinstance(last_value, str) or \
                not isinstance(count, int) or count < 1:
            raise ValueError("Invalid instance deletion observation checkpoint.")
        first, last = datetime.fromisoformat(first_value), datetime.fromisoformat(last_value)
        if first.utcoffset() is None or last.utcoffset() is None or observed_at < last or last < first:
            raise ValueError("Invalid instance deletion observation timestamps.")
        if (observed_at - last).total_seconds() >= 60:
            last, count = observed_at, count + 1
    resource.update(absence_first_at=first.isoformat(), absence_last_at=last.isoformat(),
                    absence_observations=count)
    if count >= 3 and (last - first).total_seconds() >= 120:
        resource["status"] = "DELETION_ASSUMED"
        detail = "instance terminated; child absence unverified, network cleanup permitted"
    else:
        detail = f"{detail}; {count}/3 spaced observations recorded"
    manifests.save(root, manifest)
    return detail


def instance_cleanup_ready(resource: dict) -> bool:
    if resource.get("type") != "ec2-instance" or resource.get("status") != "DELETION_ASSUMED" or \
            resource.get("best_effort_child_cleanup") is not True or resource.get("created") is not True or \
            resource.get("delete_verified") is not True or resource.get("delete_acknowledged") is not True or \
            not isinstance(resource.get("children"), dict) or \
            not isinstance(resource.get("absence_observations"), int) or resource["absence_observations"] < 3:
        return False
    try:
        first = datetime.fromisoformat(resource["absence_first_at"])
        last = datetime.fromisoformat(resource["absence_last_at"])
    except (KeyError, TypeError, ValueError):
        return False
    return first.utcoffset() is not None and last.utcoffset() is not None and \
        (last - first).total_seconds() >= 120


def load_balancer_cleanup_children(session, manifest: dict, parent: dict) -> list[dict]:
    if manifest.get("account") != guard(session).get("Account") or \
            manifest.get("region") != session.region_name:
        raise ValueError("Manifest account or region does not match the caller.")
    owner = parent.get("ownership_tags")
    if parent.get("type") not in ("elb-v2", "elb-classic") or parent.get("status") != "BUNDLE_CLEANUP_PENDING" or \
            not isinstance(parent.get("bundle_config"), dict) or \
            parent["bundle_config"].get("accept_best_effort") is not True or \
            parent.get("created") is not True or not parent.get("id") or \
            not parent.get("creation_identity") or parent.get("delete_verified") is not True or \
            parent.get("delete_acknowledged") is not True or not isinstance(owner, dict) or \
            owner.get("run-id") != manifest["run_id"] or owner.get("team") != "omnitrix" or \
            owner.get("managed-by") != "aws-resource-tool" or not owner.get("created-by") or \
            parent.get("base") is not None or "aws-resource-base" in owner:
        raise ValueError("Load balancer cleanup evidence is incomplete.")
    children = [item for item in manifest["resources"] if item.get("managed_parent") == parent["key"]]
    expected_children = ["vpc", "subnet", "subnet", "security-group"]
    if parent.get("bundle_config", {}).get("lb_type") == "network":
        expected_children.append("elb-v2-target-group")
    if Counter(item["type"] for item in children) != Counter(expected_children) or \
            len(parent["dependencies"]) != len(children) or \
            set(parent["dependencies"]) != {item["key"] for item in children}:
        raise ValueError("Load balancer cleanup graph is incomplete.")
    vpc = next(item for item in children if item["type"] == "vpc")
    if vpc["dependencies"] or any(item["dependencies"] != [vpc["key"]]
                                  for item in children if item is not vpc):
        raise ValueError("Load balancer network dependencies are invalid.")
    if any(item["status"] == "CANCELLED" and (item.get("id") is not None or item.get("created") is not False)
           for item in children):
        raise ValueError("Cancelled load balancer child has uncertain creation evidence.")
    if handler_for_resource(parent).exists(session, parent["id"]):
        raise ValueError("Load balancer absence is unverified; network cleanup is blocked.")
    return children


def finish_load_balancer_cleanup(session, root: Path, manifest: dict, parent: dict) -> bool:
    children = load_balancer_cleanup_children(session, manifest, parent)
    if any(item["status"] not in ("DELETED", "CANCELLED") for item in children):
        return False
    parent["status"] = "DELETION_ASSUMED"
    parent["deletion_observed_at"] = now()
    manifests.save(root, manifest)
    return True


def route53_cleanup_children(session, manifest: dict, parent: dict) -> list[dict]:
    if manifest.get("account") != guard(session).get("Account") or \
            manifest.get("region") != session.region_name:
        raise ValueError("Manifest account or region does not match the caller.")
    if parent.get("type") not in route53_executor.PARENT_KINDS or \
            parent.get("status") != "BUNDLE_CLEANUP_PENDING" or parent.get("created") is not True or \
            not parent.get("id") or not parent.get("creation_identity") or \
            parent.get("delete_verified") is not True or parent.get("delete_acknowledged") is not True:
        raise ValueError("Route 53 bundle cleanup evidence is incomplete.")
    owner = parent.get("ownership_tags")
    if not isinstance(owner, dict) or owner.get("run-id") != manifest["run_id"] or \
            owner.get("team") != "omnitrix" or owner.get("managed-by") != "aws-resource-tool" or \
            not owner.get("created-by") or "aws-resource-base" in owner:
        raise ValueError("Route 53 bundle ownership evidence is incomplete.")
    children = [item for item in manifest["resources"] if item.get("managed_parent") == parent["key"]]
    expected = (["vpc"] if parent["type"] == "route53-hosted-zone" else
                ["vpc", "subnet", "subnet", route53_executor.SECURITY_GROUP_KIND])
    if Counter(item.get("type") for item in children) != Counter(expected) or \
            len(parent.get("dependencies", [])) != len(children) or \
            set(parent["dependencies"]) != {item.get("key") for item in children}:
        raise ValueError("Route 53 bundle cleanup graph is incomplete.")
    by_kind = {}
    for child in children:
        by_kind.setdefault(child["type"], []).append(child)
    vpc = by_kind["vpc"][0]
    if vpc.get("dependencies") or any(child.get("dependencies") != [vpc["key"]]
                                      for child in children if child is not vpc):
        raise ValueError("Route 53 bundle child dependencies are invalid.")
    if any(item.get("status") == "CANCELLED" and
           (item.get("id") is not None or item.get("created") is not False) for item in children):
        raise ValueError("Cancelled Route 53 child has uncertain creation evidence.")
    if handler_for_resource(parent).exists(session, parent["id"]):
        raise ValueError("Route 53 parent absence is unverified; child cleanup is blocked.")
    return children


def finish_route53_cleanup(session, root: Path, manifest: dict, parent: dict) -> bool:
    children = route53_cleanup_children(session, manifest, parent)
    if any(item.get("status") not in ("DELETED", "CANCELLED") for item in children):
        return False
    parent["status"] = "DELETED"
    parent["deleted_at"] = now()
    manifests.save(root, manifest)
    return True


def asg_absence_observed(resource: dict) -> bool:
    count = resource.get("absence_observations")
    first = resource.get("absence_first_at")
    last = resource.get("absence_last_at")
    if type(count) is not int or count < 3 or not isinstance(first, str) or not isinstance(last, str):
        return False
    try:
        start = datetime.fromisoformat(first)
        end = datetime.fromisoformat(last)
    except ValueError:
        return False
    return start.utcoffset() is not None and end.utcoffset() is not None and \
        (end - start).total_seconds() >= 120


def asg_cleanup_children(session, manifest: dict, parent: dict) -> list[dict]:
    if manifest.get("account") != guard(session).get("Account") or \
            manifest.get("region") != session.region_name:
        raise ValueError("Manifest account or region does not match the caller.")
    owner = parent.get("ownership_tags")
    cancelled = parent.get("status") == "CANCELLED" and parent.get("id") is None and \
        parent.get("created") is False
    observed = parent.get("status") == "BUNDLE_CLEANUP_PENDING" and \
        parent.get("created") is True and bool(parent.get("id")) and bool(parent.get("creation_identity")) and \
        parent.get("delete_verified") is True and parent.get("delete_acknowledged") is True and \
        asg_absence_observed(parent)
    if parent.get("type") != "asg" or not (cancelled or observed) or \
            not isinstance(parent.get("bundle_config"), dict) or \
            parent["bundle_config"].get("accept_best_effort") is not True or \
            parent["bundle_config"].get("accept_best_effort_cleanup") is not True or \
            not isinstance(owner, dict) or owner.get("run-id") != manifest["run_id"] or \
            owner.get("team") != "omnitrix" or owner.get("managed-by") != "aws-resource-tool" or \
            not owner.get("created-by") or parent.get("base") is not None or "aws-resource-base" in owner:
        raise ValueError("ASG cleanup evidence is incomplete.")
    children = [item for item in manifest["resources"] if item.get("managed_parent") == parent["key"]]
    if Counter(item["type"] for item in children) != Counter(
            ["vpc", "subnet", "security-group", "asg-launch-template"]) or \
            len(parent["dependencies"]) != len(children) or \
            set(parent["dependencies"]) != {item["key"] for item in children}:
        raise ValueError("ASG cleanup graph is incomplete.")
    by_kind = {item["type"]: item for item in children}
    vpc = by_kind["vpc"]["key"]
    subnet = by_kind["subnet"]["key"]
    group = by_kind["security-group"]["key"]
    if by_kind["vpc"]["dependencies"] or by_kind["subnet"]["dependencies"] != [vpc] or \
            by_kind["security-group"]["dependencies"] != [vpc] or \
            by_kind["asg-launch-template"]["dependencies"] != [vpc, subnet, group]:
        raise ValueError("ASG child dependency graph is invalid.")
    if any(item["status"] == "CANCELLED" and (item.get("id") is not None or item.get("created") is not False)
           for item in children):
        raise ValueError("Cancelled ASG child has uncertain creation evidence.")
    if not cancelled and handler_for_resource(parent).exists(session, parent["id"]):
        raise ValueError("ASG absence is unverified; child cleanup is blocked.")
    for child in children:
        if asg_child_cleanup_ready(child) and handler_for_resource(child).exists(session, child["id"]):
            raise ValueError("A previously absent ASG bundle child is present; cleanup is blocked.")
    return children


def asg_child_cleanup_ready(resource: dict) -> bool:
    return resource.get("status") == "DELETION_ASSUMED" and \
        resource.get("created") is True and resource.get("delete_verified") is True and \
        resource.get("delete_acknowledged") is True and \
        isinstance(resource.get("id"), str) and bool(resource["id"]) and \
        isinstance(resource.get("creation_identity"), str) and bool(resource["creation_identity"]) and \
        asg_absence_observed(resource)


def observe_asg_deletion(session, root: Path, manifest: dict, resource: dict) -> str:
    handler = handler_for_resource(resource)
    if handler.exists(session, resource["id"]):
        resource.pop("absence_first_at", None)
        resource.pop("absence_last_at", None)
        resource.pop("absence_observations", None)
        manifests.save(root, manifest)
        return "resource still present"
    observed_at = datetime.fromisoformat(now())
    first_value = resource.get("absence_first_at")
    last_value = resource.get("absence_last_at")
    count = resource.get("absence_observations", 0)
    if first_value is None and last_value is None and count == 0:
        first = observed_at
        last = observed_at
        count = 1
    else:
        if not isinstance(first_value, str) or not isinstance(last_value, str) or \
                type(count) is not int or count < 1:
            raise ValueError("Invalid ASG bundle absence checkpoint.")
        first = datetime.fromisoformat(first_value)
        last = datetime.fromisoformat(last_value)
        if first.utcoffset() is None or last.utcoffset() is None or observed_at < last or last < first:
            raise ValueError("Invalid ASG bundle absence timestamps.")
        if (observed_at - last).total_seconds() >= 60:
            last = observed_at
            count += 1
    resource["absence_first_at"] = first.isoformat()
    resource["absence_last_at"] = last.isoformat()
    resource["absence_observations"] = count
    if count >= 3 and (last - first).total_seconds() >= 120:
        resource["status"] = "BUNDLE_CLEANUP_PENDING" if resource["type"] == "asg" else "DELETION_ASSUMED"
        detail = "best-effort absence observed; deletion remains unverified"
    else:
        detail = f"{count}/3 spaced absence observations recorded"
    manifests.save(root, manifest)
    return detail


def finish_asg_cleanup(session, root: Path, manifest: dict, parent: dict) -> bool:
    children = asg_cleanup_children(session, manifest, parent)
    if any(not asg_child_cleanup_ready(item) and item["status"] != "CANCELLED" for item in children):
        return False
    parent["status"] = "DELETION_ASSUMED"
    parent["deletion_observed_at"] = now()
    manifests.save(root, manifest)
    return True


def wait_asg_deletion(session, root: Path, manifest: dict, resource: dict) -> None:
    if resource.get("created") is not True or not resource.get("id") or \
            not resource.get("creation_identity") or resource.get("delete_verified") is not True or \
            resource.get("delete_acknowledged") is not True:
        raise ValueError("ASG bundle deletion outcome is unknown; use status --recover and investigate.")
    parent = next((item for item in manifest["resources"]
                   if item.get("key") == resource.get("managed_parent")), None)
    owner = resource if resource["type"] == "asg" else parent
    if owner is None or owner.get("type") != "asg" or \
            not isinstance(owner.get("bundle_config"), dict) or \
            owner["bundle_config"].get("accept_best_effort_cleanup") is not True:
        raise ValueError("Best-effort ASG cleanup approval is missing.")
    deadline = monotonic() + 300
    while True:
        guard(session)
        if parent is not None:
            asg_cleanup_children(session, manifest, parent)
        detail = observe_asg_deletion(session, root, manifest, resource)
        print(f"{resource['type']} {resource['id']}: {detail}")
        if resource["status"] in ("BUNDLE_CLEANUP_PENDING", "DELETION_ASSUMED"):
            return
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise ValueError("ASG bundle deletion is pending; five-minute resource wait timed out. "
                             "Use status --recover, then repeat delete; do not retry unknown outcomes.")
        sleep(min(60, remaining))


def waits_for_load_balancer_cleanup(resource: dict) -> bool:
    config = resource.get("bundle_config")
    return resource.get("type") == "elb-classic" or (
        resource.get("type") == "elb-v2" and isinstance(config, dict)
        and config.get("lb_type") == "application"
    )


def change(session, root: Path, manifest: dict, resources: list[dict],
           operation: str, changes: dict[str, str | None] | None = None,
           dry_run: bool = False) -> None:
    if operation not in ("tag", "delete") or not resources:
        raise ValueError("Select at least one resource and a valid operation.")
    if operation == "tag":
        if changes is None:
            raise ValueError("Tag changes are required.")
        parse_changes([f"{k}={v}" for k, v in changes.items() if v is not None],
                      [k for k, v in changes.items() if v is None])
    from . import ecs_executor, eks_executor, lambda_executor, rds_executor
    if any(item["type"] == eks_executor.KIND for item in manifest["resources"]):
        return eks_executor.change(session, root, manifest, resources, operation, changes, dry_run)
    if any(item["type"] in ("lambda", lambda_executor.ROLE_KIND) for item in manifest["resources"]):
        return lambda_executor.change(session, root, manifest, resources, operation, changes, dry_run)
    if any(item["type"] in rds_executor.KINDS for item in manifest["resources"]):
        return rds_executor.change(session, root, manifest, resources, operation, changes, dry_run)
    if any(item["type"] in ecs_executor.KINDS for item in manifest["resources"]):
        return ecs_executor.change(session, root, manifest, resources, operation, changes, dry_run)
    guard(session)
    manifest = manifests.load(root, manifest["run_id"])
    ids = [r["id"] if r["id"] is not None else r.get("key") for r in resources]
    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate selected resource.")
    tracked = {r["id"]: r for r in manifest["resources"] if r["id"] is not None}
    tracked.update({r["key"]: r for r in manifest["resources"]
                    if r["id"] is None and r.get("key")})
    if any(item not in tracked for item in ids):
        raise ValueError("A selected resource is not uniquely tracked.")
    resources = [tracked[item] for item in ids]
    by_key = {resource.get("key", resource["id"]): resource for resource in manifest["resources"]}
    selected_keys = {resource.get("key", resource["id"]) for resource in resources}
    def finished_asg_child(item: dict) -> bool:
        parent = by_key.get(item.get("managed_parent"))
        return parent is not None and parent.get("type") == "asg" and asg_child_cleanup_ready(item)

    for resource in resources:
        parent_key = resource.get("managed_parent")
        if parent_key:
            parent = by_key.get(parent_key)
            if parent is None:
                raise ValueError("Managed parent is missing.")
            if parent["status"] not in ("CANCELLED", "DELETED", "DELETION_ASSUMED") and \
                    parent_key not in selected_keys:
                raise ValueError("Managed children cannot be selected independently.")
            if parent["status"] in ("CANCELLED", "DELETED"):
                siblings = {item["key"] for item in manifest["resources"]
                            if item.get("managed_parent") == parent_key and
                            item["status"] not in ("DELETED", "CANCELLED") and not finished_asg_child(item)}
                if parent["type"] in ("elb-v2", "elb-classic") and parent["status"] == "DELETED" and siblings:
                    raise ValueError("Legacy load balancer cleanup state requires manual investigation.")
                if operation != "delete" or not siblings <= selected_keys:
                    raise ValueError("Managed bundle cleanup requires the whole managed group.")
            if parent["status"] == "DELETION_ASSUMED":
                siblings = {item["key"] for item in manifest["resources"]
                            if item.get("managed_parent") == parent_key and item["status"] != "DELETED"}
                if operation != "delete" or not siblings <= selected_keys or not instance_cleanup_ready(parent):
                    raise ValueError("Instance network cleanup requires the whole managed group.")
        else:
            siblings = {item["key"] for item in manifest["resources"]
                        if item.get("managed_parent") == resource["key"] and
                        item["status"] not in ("DELETED", "CANCELLED") and not finished_asg_child(item)}
            if not siblings <= selected_keys:
                raise ValueError("Managed bundle operations require the whole managed group.")
    if operation == "delete":
        key_for = lambda resource: resource.get("key", resource["id"])
        all_keys = {key_for(resource) for resource in manifest["resources"]}
        if any(dep not in all_keys for resource in manifest["resources"]
               for dep in resource["dependencies"]):
            raise ValueError("Manifest dependency is missing.")
        selected = {key_for(resource) for resource in resources}
        for resource in manifest["resources"]:
            assumed_instance = instance_cleanup_ready(resource)
            if resource.get("status") not in ("DELETED", "CANCELLED") and not assumed_instance and \
                    not finished_asg_child(resource) and \
                    key_for(resource) not in selected and \
                    selected.intersection(resource.get("dependencies", [])):
                raise ValueError("An active dependent resource was not selected.")
        ordered = []
        remaining = list(resources)
        while remaining:
            ready = [resource for resource in reversed(remaining) if not any(
                key_for(resource) in other.get("dependencies", [])
                for other in remaining if other is not resource
            )]
            if not ready:
                raise ValueError("Resource dependency cycle detected.")
            for resource in ready:
                ordered.append(resource)
                remaining.remove(resource)
        resources = ordered
    statuses = ("ACTIVE", "FAILED", "CLEANUP_READY", "DELETE_PENDING") \
        if operation == "delete" else ("ACTIVE",)
    for resource in resources:
        if operation == "delete" and resource["status"] == "BUNDLE_CLEANUP_PENDING":
            if resource["type"] == "asg":
                asg_cleanup_children(session, manifest, resource)
            elif resource["type"] in route53_executor.PARENT_KINDS:
                route53_cleanup_children(session, manifest, resource)
            else:
                load_balancer_cleanup_children(session, manifest, resource)
    handlers = []
    for resource in resources:
        parent = by_key.get(resource.get("managed_parent"))
        pending_asg = operation == "delete" and resource["status"] == "DELETE_PENDING" and (
            resource["type"] == "asg" or (parent is not None and parent["type"] == "asg"))
        if pending_asg:
            if resource.get("created") is not True or not resource.get("id") or \
                    not resource.get("creation_identity") or resource.get("delete_verified") is not True or \
                    resource.get("delete_acknowledged") is not True:
                raise ValueError("ASG bundle deletion outcome is unknown; use status --recover and investigate.")
            handlers.append(None)
        elif operation == "delete" and resource["status"] in (
                "DELETED", "CANCELLED", "BUNDLE_CLEANUP_PENDING"):
            handlers.append(None)
        else:
            handlers.append(verify(session, manifest, resource, statuses=statuses))
    if dry_run:
        return
    deadline = monotonic() + 300 if operation == "delete" and any(
        waits_for_load_balancer_cleanup(item) for item in resources
    ) else None
    for resource, handler in zip(resources, handlers):
        if operation == "delete" and resource["status"] == "DELETE_PENDING":
            wait_asg_deletion(session, root, manifest, resource)
            continue
        if handler is None:
            continue
        guard(session)
        verify(session, manifest, resource, statuses=statuses)
        if operation == "delete" and resource.get("managed_parent"):
            parent = by_key[resource["managed_parent"]]
            if waits_for_load_balancer_cleanup(parent) and deadline is not None and monotonic() >= deadline:
                raise ValueError("Deletion is pending; the load balancer cleanup wait timed out.")
            if parent["status"] == "BUNDLE_CLEANUP_PENDING":
                if parent["type"] == "asg":
                    asg_cleanup_children(session, manifest, parent)
                elif parent["type"] in route53_executor.PARENT_KINDS:
                    route53_cleanup_children(session, manifest, parent)
                else:
                    load_balancer_cleanup_children(session, manifest, parent)
            if parent["type"] == "asg" and parent["status"] == "CANCELLED":
                asg_cleanup_children(session, manifest, parent)
            if parent["status"] == "DELETION_ASSUMED":
                instance_handler = registry.HANDLERS.get("ec2-instance")
                if not instance_cleanup_ready(parent) or not isinstance(instance_handler, InstanceHandler):
                    raise ValueError("Instance cleanup evidence is invalid.")
                detail = observe_instance_deletion(session, root, manifest, parent, instance_handler)
                if not instance_cleanup_ready(parent):
                    raise ValueError(f"Instance child cleanup is pending: {detail}")
        if operation == "tag":
            assert changes is not None
            if isinstance(handler, InstanceHandler):
                check_instance_children(session, root, manifest, resource, handler)
            resource["status"] = "TAG_PENDING"
            resource["pending_tags"] = changes
            manifests.save(root, manifest)
            handler.update_tags(session, resource["id"], changes)
            if isinstance(handler, InstanceHandler):
                for child_id in handler.child_tags(session, resource["children"]):
                    guard(session)
                    handler.update_tags(session, child_id, changes)
                check_instance_children(session, root, manifest, resource, handler)
                if not instance_tags_match(session, resource, handler, changes):
                    raise ValueError("Instance child tag readback did not match the requested changes.")
            actual = handler.read_tags(session, resource["id"])
            if any((key in actual if value is None else actual.get(key) != value)
                   for key, value in changes.items()):
                raise ValueError("Tag readback did not match the requested changes.")
            if isinstance(handler, ApplicationLoadBalancerHandler) and not handler.tag_changes_match(
                    session, resource["id"], resource["creation_identity"], changes):
                raise ValueError("Load balancer and listener tag readback did not match the requested changes.")
            if any(actual.get(key) != value for key, value in resource["ownership_tags"].items()):
                raise ValueError("Ownership tag verification failed.")
            resource["status"] = "ACTIVE"
            del resource["pending_tags"]
            manifests.save(root, manifest)
        else:
            partial_public = resource["status"] == "CLEANUP_READY"
            if isinstance(handler, InstanceHandler):
                check_instance_children(session, root, manifest, resource, handler)
                resource["status"] = "DELETE_PENDING"
                resource["delete_verified"] = True
                manifests.save(root, manifest)

                def checkpoint(children: dict) -> None:
                    resource["observed_children"] = children
                    manifests.save(root, manifest)

                handler.terminate(session, resource["id"], resource["creation_identity"],
                                  resource["ownership_tags"], resource["launch_children"],
                                  resource["children"], checkpoint, allow_missing_receipt=True)
                resource["delete_acknowledged"] = True
                manifests.save(root, manifest)
                raise ValueError("Instance termination is pending; use status --recover.")
            if isinstance(handler, DhcpOptionsHandler):
                by_key = {item.get("key", item["id"]): item for item in manifest["resources"]}
                for key in resource["dependencies"]:
                    verify(session, manifest, by_key[key])
                dependencies = {key: Dependency(by_key[key]["type"], by_key[key]["id"])
                                for key in resource["dependencies"]}
                resource["status"] = "RESTORE_PENDING"
                manifests.save(root, manifest)
                guard(session)
                handler.restore(session, resource["id"], resource["creation_identity"], dependencies)
                resource["restored"] = True
                manifests.save(root, manifest)
            if isinstance(handler, (PublicInternetGatewayHandler, PublicRouteTableHandler)) and not partial_public:
                def checkpoint(status: str) -> None:
                    guard(session)
                    resource["status"] = status
                    manifests.save(root, manifest)

                handler.prepare_delete(session, resource["id"], resource["creation_identity"], checkpoint)
                public_cleanup_ready(session, root, manifest, resource)
                partial_public = True
            if partial_public:
                verify(session, manifest, resource, statuses=("CLEANUP_READY",))
                resource["public_cleanup_prepared"] = True
            if isinstance(handler, TargetGroupHandler):
                handler.ensure_deletable(session, resource["id"])
            previous_status = resource["status"]
            while True:
                resource["status"] = "DELETE_PENDING"
                resource["delete_verified"] = True
                resource.pop("delete_rejection", None)
                manifests.save(root, manifest)
                try:
                    if partial_public:
                        if isinstance(handler, PublicRouteTableHandler):
                            handler.delete_partial(session, resource["id"], resource["creation_identity"],
                                                   resource.get("cleanup_route_acknowledged") is True,
                                                   resource.get("cleanup_disassociation_acknowledged") is True)
                        else:
                            handler.delete_partial(session, resource["id"], resource["creation_identity"])
                    elif callable(getattr(handler, "delete_tracked", None)):
                        def checkpoint(operation_name: str, change_id: str | None) -> None:
                            guard(session)
                            resource["route53_delete_operation"] = operation_name
                            if change_id is None:
                                resource.pop("route53_delete_change_id", None)
                            else:
                                resource["route53_delete_change_id"] = change_id
                            manifests.save(root, manifest)

                        handler.delete_tracked(session, resource, checkpoint)
                    else:
                        handler.delete(session, resource["id"])
                except ClientError as exc:
                    metadata = exc.response.get("ResponseMetadata", {})
                    if resource["type"] == "security-group" and \
                            exc.operation_name == "DeleteSecurityGroup" and \
                            exc.response.get("Error", {}).get("Code") == "DependencyViolation" and \
                            metadata.get("HTTPStatusCode") == 400 and \
                            isinstance(metadata.get("RequestId"), str) and metadata["RequestId"]:
                        resource["status"] = previous_status
                        resource["delete_rejection"] = {
                            "code": "DependencyViolation", "request_id": metadata["RequestId"],
                        }
                        manifests.save(root, manifest)
                        parent = by_key.get(resource.get("managed_parent"))
                        if parent and waits_for_load_balancer_cleanup(parent) and \
                                parent["status"] == "BUNDLE_CLEANUP_PENDING" and deadline is not None:
                            remaining = deadline - monotonic()
                            if remaining > 0:
                                print("Security group still has a dependency; waiting to retry cleanup.")
                                sleep(min(10, remaining))
                                guard(session)
                                if monotonic() < deadline:
                                    verify(session, manifest, resource, statuses=(previous_status,))
                                    load_balancer_cleanup_children(session, manifest, parent)
                                    if monotonic() < deadline:
                                        continue
                            raise ValueError(
                                "Deletion is pending; the load balancer cleanup wait timed out. "
                                "Resolve the security group dependency and repeat delete."
                            ) from exc
                    raise
                break
            resource["delete_acknowledged"] = True
            manifests.save(root, manifest)
            parent = by_key.get(resource.get("managed_parent"))
            if resource["type"] == "asg" or (parent is not None and parent.get("type") == "asg"):
                wait_asg_deletion(session, root, manifest, resource)
                continue
            if isinstance(handler, VolumeHandler):
                detail, _ = observe_volume_deletion(session, root, manifest, resource, handler)
                raise ValueError(f"Deletion is pending: {detail}")
            exists = handler.exists(session, resource["id"])
            parent = by_key.get(resource.get("managed_parent"))
            waiting_bundle = waits_for_load_balancer_cleanup(resource) or (
                parent is not None and waits_for_load_balancer_cleanup(parent))
            if exists and waiting_bundle and deadline is not None:
                print(f"Waiting for {resource['type']} deletion before continuing cleanup.")
                while exists:
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        raise ValueError("Deletion is pending; the load balancer cleanup wait timed out.")
                    sleep(min(10, remaining))
                    guard(session)
                    exists = handler.exists(session, resource["id"])
            if not exists:
                if resource["type"] in ("elb-v2", "elb-classic", "asg") or \
                        resource["type"] in route53_executor.PARENT_KINDS:
                    resource["status"] = "BUNDLE_CLEANUP_PENDING"
                else:
                    resource["status"] = "DELETED"
                    resource["deleted_at"] = now()
                manifests.save(root, manifest)
            else:
                raise ValueError("Deletion is pending; dependent resources were not deleted.")
    if operation == "delete":
        for resource in resources:
            if resource["status"] == "BUNDLE_CLEANUP_PENDING":
                if resource["type"] == "asg":
                    finish_asg_cleanup(session, root, manifest, resource)
                elif resource["type"] in route53_executor.PARENT_KINDS:
                    finish_route53_cleanup(session, root, manifest, resource)
                else:
                    finish_load_balancer_cleanup(session, root, manifest, resource)


def retry_elbv2_tags(session, root: Path, run_id: str, resource_id: str,
                     expected_changes: dict) -> None:
    """Explicitly reapply a checkpointed ELBv2 tag operation."""
    manifest = manifests.load(root, run_id)
    if manifest.get("account") != guard(session).get("Account") or manifest.get("region") != session.region_name:
        raise ValueError("Manifest account or region does not match the caller.")
    pending = [item for item in manifest["resources"]
               if item["type"] == "elb-v2" and item["status"] == "TAG_PENDING"]
    if len(pending) != 1 or pending[0].get("id") != resource_id or \
            pending[0].get("pending_tags") != expected_changes:
        raise ValueError("The pending ELBv2 tag operation changed; review it again.")
    resource = pending[0]
    changes = resource["pending_tags"]
    if not isinstance(changes, dict) or not changes or any(
            not isinstance(key, str) or not key or
            (value is not None and (not isinstance(value, str) or not value))
            for key, value in changes.items()):
        raise ValueError("Pending tag changes are invalid.")
    checked = parse_changes([f"{key}={value}" for key, value in changes.items() if value is not None],
                            [key for key, value in changes.items() if value is None])
    if checked != changes:
        raise ValueError("Pending tag changes are invalid.")
    by_key = {item.get("key", item["id"]): item for item in manifest["resources"]}
    for key in resource["dependencies"]:
        if key not in by_key:
            raise ValueError("Pending tag operation has a missing dependency.")
        verify(session, manifest, by_key[key])
    handler = verify(session, manifest, resource, statuses=("TAG_PENDING",))
    if not isinstance(handler, ApplicationLoadBalancerHandler):
        raise ValueError("Pending ELBv2 handler is invalid.")
    if not handler.tag_changes_match(session, resource_id, resource["creation_identity"], changes):
        handler.update_tags(session, resource_id, changes)
    verify(session, manifest, resource, statuses=("TAG_PENDING",))
    if not handler.tag_changes_match(session, resource_id, resource["creation_identity"], changes):
        raise ValueError("Load balancer and listener tag changes remain unverified.")
    resource["status"] = "ACTIVE"
    del resource["pending_tags"]
    manifests.save(root, manifest)


def recover(session, root: Path, run_id: str) -> tuple[list[str], bool]:
    """Reconcile receipts and resume checkpointed initialization and cleanup."""
    manifest = manifests.load(root, run_id)
    from . import eks_executor, lambda_executor, rds_executor
    if any(item["type"] == eks_executor.KIND for item in manifest["resources"]):
        return eks_executor.recover(session, root, manifest)
    if any(item["type"] in ("lambda", lambda_executor.ROLE_KIND) for item in manifest["resources"]):
        return lambda_executor.recover(session, root, manifest)
    if any(item["type"] in rds_executor.KINDS for item in manifest["resources"]):
        return rds_executor.recover(session, root, manifest)
    identity = guard(session)
    if manifest.get("account") != identity.get("Account") or manifest.get("region") != session.region_name:
        raise ValueError("Manifest account or region does not match the caller.")
    by_key = {resource.get("key", resource["id"]): resource for resource in manifest["resources"]}
    results = []
    unresolved = False
    for resource in manifest["resources"]:
        status = resource["status"]
        label = resource.get("id") or resource.get("key")
        from . import ecs_executor
        ecs_run = any(item["type"] in ecs_executor.KINDS for item in manifest["resources"])
        if ecs_run and status in ("DELETE_PENDING", "BUNDLE_CLEANUP_PENDING", "DELETION_ASSUMED"):
            results.append(f"{label}: {ecs_executor.recover_deletion(session, root, manifest, resource)}")
            unresolved = True
            continue
        if status == "PLANNED":
            resource["status"] = "CANCELLED"
            manifests.save(root, manifest)
            results.append(f"{label}: cancelled unstarted operation")
        elif status == "CREATING":
            results.append(f"{label}: uncertain creation; manual investigation required")
            unresolved = True
        elif status in ("PUBLIC_ATTACH_ACK", "PUBLIC_ASSOC_ACK"):
            if any(dep not in by_key or by_key[dep]["status"] != "ACTIVE"
                   for dep in resource["dependencies"]):
                results.append(f"{label}: public-network prerequisite not verified")
                unresolved = True
                continue
            for key in resource["dependencies"]:
                verify(session, manifest, by_key[key])
            verify(session, manifest, resource, statuses=(status,))
            resource["initialized"] = True
            resource["status"] = "ACTIVE"
            manifests.save(root, manifest)
            results.append(f"{label}: public-network initialization verified")
        elif status in ("PUBLIC_ATTACH_PENDING", "PUBLIC_ROUTE_PENDING", "PUBLIC_ASSOC_PENDING",
                        "PUBLIC_DETACH_PENDING", "PUBLIC_DISASSOC_PENDING"):
            results.append(f"{label}: public-network mutation outcome requires manual investigation")
            unresolved = True
        elif status in ("PUBLIC_DETACH_ACK", "PUBLIC_DISASSOC_ACK"):
            expected_kind = "public-internet-gateway" if status == "PUBLIC_DETACH_ACK" else "public-route-table"
            if resource["type"] != expected_kind or any(
                    dep not in by_key or by_key[dep]["status"] != "ACTIVE"
                    for dep in resource["dependencies"]):
                results.append(f"{label}: public-network cleanup prerequisite or state invalid")
                unresolved = True
                continue
            for key in resource["dependencies"]:
                verify(session, manifest, by_key[key])
            try:
                public_cleanup_ready(session, root, manifest, resource)
            except ValueError:
                results.append(f"{label}: public-network cleanup state unverified; manual investigation required")
                unresolved = True
                continue
            results.append(f"{label}: public-network cleanup verified; ready for deletion")
        elif status in ("ASSOCIATE_PENDING", "RESTORE_PENDING"):
            if resource["type"] != "dhcp-options" or any(
                    dep not in by_key or by_key[dep]["status"] != "ACTIVE"
                    for dep in resource["dependencies"]):
                results.append(f"{label}: DHCP prerequisite or recovery state invalid")
                unresolved = True
                continue
            handler = verify(session, manifest, resource, statuses=(status,))
            for key in resource["dependencies"]:
                verify(session, manifest, by_key[key])
            dependencies = {key: Dependency(by_key[key]["type"], by_key[key]["id"])
                            for key in resource["dependencies"]}
            _, previous, current = handler.association(
                session, resource["id"], resource["creation_identity"], dependencies
            )
            expected = resource["id"] if status == "ASSOCIATE_PENDING" else previous
            if current != expected:
                results.append(f"{label}: DHCP association outcome unverified; manual investigation required")
                unresolved = True
                continue
            resource["initialized" if status == "ASSOCIATE_PENDING" else "restored"] = True
            resource["status"] = "ACTIVE"
            manifests.save(root, manifest)
            results.append(f"{label}: DHCP association verified; resource active")
        elif status in ("UNVERIFIED", "PUBLIC_ROUTE_ACK", "TAG_PENDING"):
            if any(dep not in by_key or by_key[dep]["status"] != "ACTIVE"
                   for dep in resource["dependencies"]):
                results.append(f"{label}: prerequisite not verified")
                unresolved = True
                continue
            handler = handler_for_resource(resource)
            if status == "UNVERIFIED" and isinstance(handler, ClassicLoadBalancerHandler):
                try:
                    identity = json.loads(resource["creation_identity"])
                except (KeyError, TypeError, json.JSONDecodeError) as exc:
                    raise ValueError("Classic Load Balancer creation evidence is invalid.") from exc
                if not isinstance(identity, dict):
                    raise ValueError("Classic Load Balancer creation evidence is invalid.")
                if "CreatedTime" not in identity:
                    guard(session)
                    resource["creation_identity"] = handler.capture_identity(
                        session, resource["id"], resource["creation_identity"])
                    manifests.save(root, manifest)
            if status == "UNVERIFIED" and isinstance(handler, AutoScalingGroupHandler):
                try:
                    identity = json.loads(resource["creation_identity"])
                except (KeyError, TypeError, json.JSONDecodeError) as exc:
                    raise ValueError("ASG creation evidence is invalid.") from exc
                if not isinstance(identity, dict):
                    raise ValueError("ASG creation evidence is invalid.")
                if "arn" not in identity:
                    guard(session)
                    resource["creation_identity"] = handler.capture_identity(
                        session, resource["id"], resource["creation_identity"])
                    manifests.save(root, manifest)
            if isinstance(handler, ApplicationLoadBalancerHandler):
                if resource.get("listener_status") == "LISTENER_PENDING":
                    results.append(f"{label}: listener creation outcome unknown; manual investigation required")
                    unresolved = True
                    continue
                if status == "UNVERIFIED" and resource.get("listener_status") not in (
                        "LISTENER_ACKNOWLEDGED", "VERIFIED"):
                    results.append(f"{label}: listener was not verified; manual investigation required")
                    unresolved = True
                    continue
                if status == "UNVERIFIED" and handler.state(session, resource["id"]) != "active":
                    results.append(f"{label}: Application Load Balancer provisioning is still pending")
                    unresolved = True
                    continue
            if status == "UNVERIFIED" and isinstance(handler, InstanceHandler):
                discover_instance(session, root, manifest, resource, handler)
            if status in ("UNVERIFIED", "PUBLIC_ROUTE_ACK") and isinstance(
                    handler, (PublicInternetGatewayHandler, PublicRouteTableHandler)) and \
                    not resource.get("initialized"):
                resource["status"] = "CLEANUP_READY"
                if status == "PUBLIC_ROUTE_ACK":
                    resource["cleanup_route_acknowledged"] = True
                try:
                    verify(session, manifest, resource, statuses=("CLEANUP_READY",))
                except ValueError:
                    resource["status"] = status
                    resource.pop("cleanup_route_acknowledged", None)
                    results.append(f"{label}: partial public-network identity unverified; manual investigation required")
                    unresolved = True
                    continue
                manifests.save(root, manifest)
                results.append(f"{label}: partial public network verified for cleanup")
                continue
            initialize = getattr(handler, "initialize", None)
            if status == "UNVERIFIED" and initialize is not None:
                if resource.get("created") is not True or not resource.get("id") or \
                        not resource.get("creation_identity"):
                    results.append(f"{label}: creation evidence missing; manual investigation required")
                    unresolved = True
                    continue
                dependencies = {
                    key: Dependency(by_key[key]["type"], by_key[key]["id"])
                    for key in resource["dependencies"]
                }
                if resource["type"] == "subnet" and "availability_zone" in resource:
                    handler.verify_zone(session, resource["id"], resource["availability_zone"])
                guard(session)
                if isinstance(handler, DhcpOptionsHandler):
                    verify(session, manifest, resource, statuses=("UNVERIFIED",))
                    for key in resource["dependencies"]:
                        verify(session, manifest, by_key[key])
                    resource["status"] = "ASSOCIATE_PENDING"
                    manifests.save(root, manifest)
                initialize(session, resource["id"], resource["creation_identity"], dependencies)
                resource["initialized"] = True
                resource["status"] = "UNVERIFIED"
                manifests.save(root, manifest)
            handler = verify(session, manifest, resource, statuses=(status,))
            if status == "UNVERIFIED" and isinstance(handler, VolumeHandler):
                state = handler.state(session, resource["id"])
                if state != "available":
                    results.append(f"{label}: EBS volume state {state}; provisioning unverified")
                    unresolved = True
                    continue
            if status == "UNVERIFIED" and isinstance(handler, NatGatewayHandler):
                state = handler.state(session, resource["id"])
                if state == "pending":
                    results.append(f"{label}: NAT gateway provisioning still pending")
                    unresolved = True
                    continue
                if state == "failed":
                    resource["status"] = "FAILED"
                    manifests.save(root, manifest)
                    results.append(f"{label}: NAT gateway failed; delete the tracked run")
                    continue
                if state != "available":
                    results.append(f"{label}: NAT gateway state requires manual investigation")
                    unresolved = True
                    continue
            if status == "TAG_PENDING":
                changes = resource.get("pending_tags")
                if not isinstance(changes, dict) or not changes:
                    results.append(f"{label}: tag outcome unknown; manual investigation required")
                    unresolved = True
                    continue
                if isinstance(handler, InstanceHandler):
                    check_instance_children(session, root, manifest, resource, handler)
                    if not instance_tags_match(session, resource, handler, changes):
                        results.append(f"{label}: instance child tags unverified; manual investigation required")
                        unresolved = True
                        continue
                actual = handler.read_tags(session, resource["id"])
                if any((key in actual if value is None else actual.get(key) != value)
                       for key, value in changes.items()):
                    results.append(f"{label}: tag changes not verified; manual investigation required")
                    unresolved = True
                    continue
                if isinstance(handler, ApplicationLoadBalancerHandler) and not handler.tag_changes_match(
                        session, resource["id"], resource["creation_identity"], changes):
                    results.append(f"{label}: tag changes not verified; manual investigation required")
                    unresolved = True
                    continue
                del resource["pending_tags"]
            if status == "UNVERIFIED" and isinstance(handler, ApplicationLoadBalancerHandler):
                resource["listener_status"] = "VERIFIED"
            resource["status"] = "ACTIVE"
            manifests.save(root, manifest)
            results.append(f"{label}: verified active")
        elif status == "DELETE_PENDING":
            if resource.get("created") is not True or not resource.get("id") or \
                    not resource.get("creation_identity") or resource.get("delete_verified") is not True:
                results.append(f"{label}: deletion evidence missing; manual investigation required")
                unresolved = True
                continue
            if resource["type"] in route53_executor.KINDS:
                handler = handler_for_resource(resource)
                if resource["type"] == "route53-hosted-zone" and \
                        "route53_delete_operation" not in resource and \
                        "route53_delete_change_id" not in resource and \
                        resource.get("delete_acknowledged") is not True:
                    if not handler.exists(session, resource["id"]):
                        results.append(f"{label}: no delete request recorded and zone absent; "
                                       "manual investigation required")
                        unresolved = True
                        continue
                    verify(session, manifest, resource, statuses=("DELETE_PENDING",))
                    resource["status"] = "ACTIVE"
                    manifests.save(root, manifest)
                    results.append(f"{label}: preflight interrupted before deletion; repeat delete")
                    continue
                if resource["type"] == "route53-hosted-zone" and \
                        resource.get("delete_acknowledged") is not True and \
                        (resource.get("route53_delete_operation") != "delete" or
                         not isinstance(resource.get("route53_delete_change_id"), str) or
                         not resource["route53_delete_change_id"]):
                    results.append(f"{label}: deletion outcome unknown; manual investigation required")
                    unresolved = True
                    continue
                if handler.exists(session, resource["id"]):
                    verify(session, manifest, resource, statuses=("DELETE_PENDING",))
                    results.append(f"{label}: deletion still pending")
                    unresolved = True
                    continue
                if resource["type"] == "route53-hosted-zone" and \
                        resource.get("delete_acknowledged") is not True and \
                        not handler.deletion_change_complete(session, resource["route53_delete_change_id"]):
                    results.append(f"{label}: deletion change still pending")
                    unresolved = True
                    continue
                resource["delete_acknowledged"] = True
                if resource["type"] in route53_executor.PARENT_KINDS:
                    resource["status"] = "BUNDLE_CLEANUP_PENDING"
                    manifests.save(root, manifest)
                    if finish_route53_cleanup(session, root, manifest, resource):
                        results.append(f"{label}: deletion and managed children confirmed absent")
                    else:
                        results.append(f"{label}: parent absent; recorded children require cleanup")
                        unresolved = True
                else:
                    resource["status"] = "DELETED"
                    resource["deleted_at"] = now()
                    manifests.save(root, manifest)
                    results.append(f"{label}: confirmed deleted")
                continue
            parent = by_key.get(resource.get("managed_parent"))
            if resource["type"] == "asg" or (parent is not None and parent.get("type") == "asg"):
                if resource.get("delete_acknowledged") is not True:
                    results.append(f"{label}: deletion outcome unknown; manual investigation required")
                else:
                    if parent is not None:
                        asg_cleanup_children(session, manifest, parent)
                    results.append(f"{label}: {observe_asg_deletion(session, root, manifest, resource)}")
                unresolved = True
                continue
            if resource["type"] == "ec2-instance":
                handler = registry.HANDLERS.get("ec2-instance")
                if not isinstance(handler, InstanceHandler):
                    raise ValueError("Instance recovery handler is unavailable.")
                if resource.get("delete_acknowledged") is not True:
                    results.append(f"{label}: termination outcome unknown; manual investigation required")
                else:
                    results.append(f"{label}: {observe_instance_deletion(session, root, manifest, resource, handler)}")
                unresolved = True
                continue
            if resource["type"] == "ec2-volume":
                handler = registry.HANDLERS.get("ec2-volume")
                if not isinstance(handler, VolumeHandler):
                    raise ValueError("Volume recovery handler is unavailable.")
                if resource.get("delete_acknowledged") is not True:
                    results.append(f"{label}: deletion outcome unknown; manual investigation required")
                else:
                    observation, _ = observe_volume_deletion(session, root, manifest, resource, handler)
                    results.append(f"{label}: {observation}")
                unresolved = True
                continue
            handler = handler_for_resource(resource)
            if resource["type"] in ("dynamodb", "ecr", "s3", "sqs", "sns", "iam-policy",
                                     "dhcp-options", "eip", "nat-gateway", "ec2-volume",
                                     "public-internet-gateway", "public-route-table",
                                     "apigw-rest", "elb-v2", "elb-classic", "elb-v2-target-group",
                                     "asg", "asg-launch-template") and \
                    resource.get("delete_acknowledged") is not True:
                results.append(f"{label}: deletion outcome unknown; manual investigation required")
                unresolved = True
                continue
            if isinstance(handler, NatGatewayHandler) and not handler.matches_generation(
                    session, resource["id"], resource["creation_identity"]):
                results.append(f"{label}: NAT gateway identity is unverified")
                unresolved = True
                continue
            if handler.exists(session, resource["id"]):
                if not isinstance(handler, NatGatewayHandler):
                    verify(session, manifest, resource, statuses=("DELETE_PENDING",))
                results.append(f"{label}: deletion still pending")
                unresolved = True
            else:
                if resource["type"] == "asg":
                    resource["status"] = "BUNDLE_CLEANUP_PENDING"
                    manifests.save(root, manifest)
                    results.append(f"{label}: ASG not found; managed children require cleanup")
                    unresolved = True
                elif resource["type"] in ("elb-v2", "elb-classic"):
                    resource["status"] = "BUNDLE_CLEANUP_PENDING"
                    manifests.save(root, manifest)
                    if finish_load_balancer_cleanup(session, root, manifest, resource):
                        results.append(f"{label}: bundle cleanup observed; deletion remains best-effort")
                        unresolved = True
                    else:
                        results.append(f"{label}: load balancer not found; managed children require cleanup")
                        unresolved = True
                else:
                    resource["status"] = "DELETED"
                    resource["deleted_at"] = now()
                    manifests.save(root, manifest)
                    results.append(f"{label}: confirmed deleted")
        elif status == "BUNDLE_CLEANUP_PENDING":
            if resource["type"] == "asg":
                if finish_asg_cleanup(session, root, manifest, resource):
                    results.append(f"{label}: bundle cleanup observed; deletion remains unverified")
                    unresolved = True
                else:
                    results.append(f"{label}: managed children require cleanup; check status before repeating delete")
                    unresolved = True
            elif resource["type"] in route53_executor.PARENT_KINDS:
                if finish_route53_cleanup(session, root, manifest, resource):
                    results.append(f"{label}: deletion and managed children confirmed absent")
                else:
                    results.append(f"{label}: recorded children require cleanup")
                    unresolved = True
            elif finish_load_balancer_cleanup(session, root, manifest, resource):
                results.append(f"{label}: bundle cleanup observed; deletion remains best-effort")
                unresolved = True
            else:
                results.append(f"{label}: managed children require cleanup")
                unresolved = True
        elif status == "DELETION_ASSUMED" and resource["type"] == "ec2-instance":
            handler = registry.HANDLERS.get("ec2-instance")
            if not isinstance(handler, InstanceHandler) or resource.get("created") is not True or \
                    not resource.get("creation_identity") or resource.get("delete_verified") is not True or \
                    resource.get("delete_acknowledged") is not True:
                results.append(f"{label}: termination evidence missing; manual investigation required")
            else:
                results.append(f"{label}: {observe_instance_deletion(session, root, manifest, resource, handler)}")
            unresolved = True
        elif status == "DELETION_ASSUMED" and resource["type"] == "ec2-volume":
            handler = registry.HANDLERS.get("ec2-volume")
            if not isinstance(handler, VolumeHandler) or resource.get("created") is not True or \
                    not resource.get("creation_identity") or resource.get("delete_verified") is not True or \
                    resource.get("delete_acknowledged") is not True:
                results.append(f"{label}: deletion evidence missing; manual investigation required")
            else:
                observation, _ = observe_volume_deletion(session, root, manifest, resource, handler)
                results.append(f"{label}: {observation}")
            unresolved = True
        elif status == "DELETION_ASSUMED":
            results.append(f"{label}: best-effort deletion assumed; absence unverified")
            unresolved = True
        elif status not in ("ACTIVE", "FAILED", "CLEANUP_READY", "DELETED", "CANCELLED"):
            results.append(f"{label}: unknown state; manual investigation required")
            unresolved = True
    return results, unresolved
