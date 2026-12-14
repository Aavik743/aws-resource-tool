"""Checkpointed private EKS control-plane bundle."""

import getpass
import json
import uuid
from collections import Counter
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from . import executor, manifests
from .handlers.eks import _RETRIES, _role_name, verify_roles
from .models import CreateSpec, CreatedResource, Dependency
from .tags import parse_changes

KIND = "eks-cluster"


def plan_for():
    vpc = CreateSpec(str(uuid.uuid4()), "vpc")
    subnets = [CreateSpec(str(uuid.uuid4()), "subnet", (vpc.key,)) for _ in range(2)]
    group = CreateSpec(str(uuid.uuid4()), "security-group", (vpc.key,))
    children = [vpc, *subnets, group]
    return [*children, CreateSpec(str(uuid.uuid4()), KIND, tuple(item.key for item in children))]


def validate_config(config):
    if not isinstance(config, dict) or set(config) != {"role_arn", "accept_risks", "accept_cost"} or \
            config.get("accept_risks") is not True or config.get("accept_cost") is not True:
        raise ValueError("EKS requires an existing cluster role, cost approval and risk acceptance.")
    _role_name(config["role_arn"])


def _graph(manifest):
    resources = manifest.get("resources")
    if not isinstance(resources, list) or Counter(item.get("type") for item in resources) != Counter(
            ("vpc", "subnet", "subnet", "security-group", KIND)):
        raise ValueError("EKS bundle graph is invalid.")
    parent = next(item for item in resources if item["type"] == KIND)
    children = [item for item in resources if item is not parent]
    keys = [item.get("key") for item in resources]
    if any(not isinstance(key, str) or not key for key in keys) or len(set(keys)) != len(keys):
        raise ValueError("EKS bundle keys are invalid.")
    vpc = next(item for item in children if item["type"] == "vpc")
    if parent.get("managed_parent") is not None or set(parent.get("dependencies", [])) != {
            item["key"] for item in children} or len(parent["dependencies"]) != len(children) or \
            vpc.get("dependencies") != [] or any(
                item.get("managed_parent") != parent["key"] or
                (item is not vpc and item.get("dependencies") != [vpc["key"]]) or
                item.get("ownership_tags") != parent.get("ownership_tags") for item in children):
        raise ValueError("EKS bundle dependencies are invalid.")
    validate_config(parent.get("bundle_config"))
    if parent.get("created") is True:
        try:
            identity = json.loads(parent.get("creation_identity", ""))
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("EKS creation evidence is invalid.") from exc
        subnets = sorted(item.get("id") or "" for item in children if item["type"] == "subnet")
        groups = [item.get("id") for item in children if item["type"] == "security-group"]
        if not isinstance(identity, dict) or identity.get("arn") != parent.get("id") or \
                identity.get("token") != parent.get("client_request_token") or identity.get("vpc") != vpc.get("id") or \
                identity.get("subnets") != subnets or identity.get("groups") != groups or \
                identity.get("role_arn") != parent["bundle_config"]["role_arn"]:
            raise ValueError("EKS creation evidence does not match the recorded bundle.")
    return parent, children


def _save_receipt(root, manifest, item, receipt):
    if not isinstance(receipt, CreatedResource) or not isinstance(receipt.resource_id, str) or \
            not receipt.resource_id:
        raise ValueError("Create returned no ID; outcome is uncertain.")
    if any(other is not item and other.get("id") == receipt.resource_id for other in manifest["resources"]):
        raise ValueError("Create returned a duplicate ID; outcome is uncertain.")
    item.update(id=receipt.resource_id, status="UNVERIFIED",
                created=isinstance(receipt.identity, str) and bool(receipt.identity))
    if item["created"]:
        item["creation_identity"] = receipt.identity
    manifests.save(root, manifest)
    if not item["created"]:
        raise ValueError("Creation evidence is incomplete; manual investigation required.")


def _wait_active(session, handler, parent):
    deadline = executor.monotonic() + 1200
    while True:
        cluster = handler.describe(session, parent["id"])
        if cluster is None:
            raise ValueError("EKS creation outcome is unverified.")
        if cluster.get("status") == "ACTIVE":
            if not handler.matches_identity(session, parent["id"], parent["creation_identity"]):
                raise ValueError("EKS creation identity could not be verified.")
            return cluster
        if cluster.get("status") not in ("CREATING", "PENDING"):
            raise ValueError("EKS creation failed or has an unexpected state.")
        remaining = deadline - executor.monotonic()
        if remaining <= 0:
            raise ValueError("EKS creation remains pending; investigate the tracked run.")
        executor.sleep(min(15, remaining))


def _network(session, handler, parent):
    cluster = handler.describe(session, parent["id"])
    if cluster is None or not handler.matches_identity(session, parent["id"], parent["creation_identity"]):
        raise ValueError("EKS identity changed before generated-network inspection.")
    network = cluster.get("resourcesVpcConfig")
    group_id = network.get("clusterSecurityGroupId")
    if not isinstance(group_id, str) or not group_id.startswith("sg-"):
        raise ValueError("EKS-generated security group is not yet available.")
    ec2 = session.client("ec2", config=_RETRIES)
    groups = ec2.describe_security_groups(GroupIds=[group_id]).get("SecurityGroups")
    if not isinstance(groups, list) or len(groups) != 1 or not isinstance(groups[0], dict):
        raise ValueError("EKS-generated security group could not be verified.")
    group = groups[0]
    identity = json.loads(parent["creation_identity"])
    tags = {tag.get("Key"): tag.get("Value") for tag in group.get("Tags", []) if isinstance(tag, dict)}
    if group.get("GroupId") != group_id or group.get("VpcId") != identity["vpc"] or \
            not group.get("GroupName", "").startswith(f"eks-cluster-sg-{identity['name']}-") or \
            tags.get("aws:eks:cluster-name") != identity["name"]:
        raise ValueError("EKS-generated security group identity is unverified.")
    interfaces = []
    token = None
    seen = set()
    for _ in range(100):
        request = {"Filters": [{"Name": "group-id", "Values": [group_id]}]}
        if token:
            request["NextToken"] = token
        response = ec2.describe_network_interfaces(**request)
        items = response.get("NetworkInterfaces")
        if not isinstance(items, list):
            raise ValueError("EKS interface response is malformed.")
        interfaces.extend(items)
        next_token = response.get("NextToken")
        if not next_token:
            break
        if not isinstance(next_token, str) or next_token in seen or len(interfaces) > 100:
            raise ValueError("EKS interface pagination is incomplete.")
        seen.add(next_token)
        token = next_token
    else:
        raise ValueError("EKS interface pagination exceeded its limit.")
    ids = []
    for eni in interfaces:
        if not isinstance(eni, dict) or eni.get("VpcId") != identity["vpc"] or \
                eni.get("SubnetId") not in identity["subnets"] or eni.get("RequesterManaged") is not True or \
                eni.get("Description") != f"Amazon EKS {identity['name']}" or \
                not isinstance(eni.get("NetworkInterfaceId"), str):
            raise ValueError("Unexpected interface uses the EKS-generated security group.")
        ids.append(eni["NetworkInterfaceId"])
    if not ids or len(ids) != len(set(ids)):
        raise ValueError("EKS-generated interfaces are missing or duplicated.")
    return group, sorted(ids)


def reconcile_creation(session, root, run_id, event_id):
    """Reconcile a recorded ARN against its CloudTrail create response."""
    try:
        if str(uuid.UUID(event_id)) != event_id:
            raise ValueError
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid EKS creation event ID is required.") from exc
    manifest = manifests.load(root, run_id)
    parent, children = _graph(manifest)
    if executor.guard(session).get("Account") != manifest.get("account") or \
            session.region_name != manifest.get("region"):
        raise ValueError("EKS manifest account or region does not match.")
    if parent.get("status") != "UNVERIFIED" or not parent.get("id") or \
            any(child.get("status") != "ACTIVE" for child in children):
        raise ValueError("EKS run is not in the expected unverified creation state.")
    if parent.get("generated_egress_pending"):
        raise ValueError("Previous EKS security-group change is uncertain; investigate before recovery.")
    for child in children:
        executor.verify(session, manifest, child)
    trail = session.client("cloudtrail", config=_RETRIES)
    response = trail.lookup_events(
        LookupAttributes=[{"AttributeKey": "EventId", "AttributeValue": event_id}])
    events = response.get("Events")
    if response.get("NextToken") or not isinstance(events, list) or len(events) != 1 or \
            not isinstance(events[0], dict) or events[0].get("EventId") != event_id:
        raise ValueError("EKS creation audit evidence is incomplete.")
    try:
        event = json.loads(events[0]["CloudTrailEvent"])
        request = event["requestParameters"]
        cluster = event["responseElements"]["cluster"]
        event_time = datetime.fromisoformat(event["eventTime"])
        run_time = datetime.fromisoformat(manifest["created_at"])
        created = datetime.fromtimestamp(cluster["createdAt"], timezone.utc)
    except (KeyError, TypeError, ValueError, OverflowError, OSError) as exc:
        raise ValueError("EKS creation audit evidence is invalid.") from exc
    if not isinstance(request, dict) or not isinstance(cluster, dict) or \
            event_time.utcoffset() is None or run_time.utcoffset() is None:
        raise ValueError("EKS creation audit evidence is invalid.")
    vpc = next(item["id"] for item in children if item["type"] == "vpc")
    subnets = sorted(item["id"] for item in children if item["type"] == "subnet")
    groups = [item["id"] for item in children if item["type"] == "security-group"]
    net = request.get("resourcesVpcConfig")
    result_net = cluster.get("resourcesVpcConfig")
    user = event.get("userIdentity")
    request_id = event.get("requestID")
    if event.get("eventID") != event_id or event.get("eventName") != "CreateCluster" or \
            event.get("eventSource") != "eks.amazonaws.com" or event.get("awsRegion") != manifest["region"] or \
            event.get("errorCode") or not isinstance(user, dict) or user.get("accountId") != manifest["account"] or \
            user.get("arn") != manifest["caller_arn"] or event_time < run_time.replace(microsecond=0) or \
            created < run_time.replace(microsecond=0) or not isinstance(request_id, str) or not request_id or \
            request.get("name") != parent["name"] or request.get("clientRequestToken") != parent["client_request_token"] or \
            request.get("roleArn") != parent["bundle_config"]["role_arn"] or \
            request.get("bootstrapSelfManagedAddons") is not False or \
            not isinstance(request.get("tags"), dict) or any(
                request["tags"].get(key) != value for key, value in parent["ownership_tags"].items()) or \
            not isinstance(net, dict) or sorted(net.get("subnetIds", [])) != subnets or \
            sorted(net.get("securityGroupIds", [])) != groups or \
            net.get("endpointPrivateAccess") is not True or net.get("endpointPublicAccess") is not False or \
            cluster.get("arn") != parent["id"] or cluster.get("name") != parent["name"] or \
            cluster.get("roleArn") != request["roleArn"] or not isinstance(result_net, dict) or \
            result_net.get("vpcId") != vpc or sorted(result_net.get("subnetIds", [])) != subnets or \
            sorted(result_net.get("securityGroupIds", [])) != groups or \
            result_net.get("endpointPrivateAccess") is not True or result_net.get("endpointPublicAccess") is not False:
        raise ValueError("CloudTrail creation evidence does not match the tracked EKS bundle.")
    identity = json.dumps({"arn": parent["id"], "name": parent["name"], "created_at": created.isoformat(),
                           "token": parent["client_request_token"], "request_id": request_id,
                           "role_arn": request["roleArn"], "vpc": vpc, "subnets": subnets,
                           "groups": groups}, sort_keys=True)
    if parent.get("created") is True:
        try:
            previous = json.loads(parent["creation_identity"])
            previous_created = datetime.fromisoformat(previous.pop("created_at"))
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ValueError("Stored EKS creation evidence is invalid.") from exc
        expected = json.loads(identity)
        expected.pop("created_at")
        if previous_created.utcoffset() is None or previous_created != created or previous != expected:
            raise ValueError("Stored EKS creation evidence differs from the audit record.")
    handler = executor.handler_for(KIND)
    if not handler.matches_identity(session, parent["id"], identity):
        raise ValueError("EKS live identity does not match its creation audit evidence.")
    actual = handler.read_tags(session, parent["id"])
    if any(actual.get(key) != value for key, value in parent["ownership_tags"].items()):
        raise ValueError("EKS ownership tags do not match the recorded run.")
    parent.update(created=True, creation_identity=identity, creation_event_id=event_id)
    manifests.save(root, manifest)
    executor.verify(session, manifest, parent, statuses=("UNVERIFIED",))
    group, enis = _network(session, handler, parent)
    generated = {"security_group": group["GroupId"], "network_interfaces": enis}
    if parent.get("generated_children") not in (None, generated):
        raise ValueError("EKS-generated network changed during recovery.")
    parent["generated_children"] = generated
    manifests.save(root, manifest)
    executor.verify(session, manifest, parent, statuses=("UNVERIFIED",))
    parent["status"] = "ACTIVE"
    manifests.save(root, manifest)


def create(session, root, kinds, tags, dry_run, plan, config):
    validate_config(config)
    ordered = executor.ordered_plan(plan if plan is not None else executor.plan_for_types(kinds, []))
    expected = Counter(("vpc", "subnet", "subnet", "security-group", KIND))
    if Counter(kinds) != expected or Counter(item.kind for item in ordered) != expected:
        raise ValueError("EKS creation plan does not match the selected bundle.")
    parent_spec = next(item for item in ordered if item.kind == KIND)
    vpc_spec = next(item for item in ordered if item.kind == "vpc")
    children = [item for item in ordered if item is not parent_spec]
    if set(parent_spec.dependencies) != {item.key for item in children} or \
            len(parent_spec.dependencies) != len(children) or vpc_spec.dependencies or any(
                item.dependencies != (vpc_spec.key,) for item in children if item is not vpc_spec):
        raise ValueError("EKS creation plan has invalid dependencies.")
    if tags:
        parse_changes([f"{key}={value}" for key, value in tags.items()], [])
    for item in ordered:
        executor.handler_for(item.kind)
    caller = executor.guard(session)
    if dry_run:
        return None
    role_ids = verify_roles(session, config["role_arn"])
    zones = executor.ApplicationLoadBalancerHandler.availability_zones(session)
    run = str(uuid.uuid4())
    owner = {"team": "omnitrix", "managed-by": "aws-resource-tool",
             "created-by": getpass.getuser(), "run-id": run}
    complete_tags = {**tags, **owner, "Name": "aws-resource-" + "0" * 36}
    if len(complete_tags) > 50 or any(
            not isinstance(key, str) or not 1 <= len(key) <= 128 or
            not isinstance(value, str) or len(value) > 256 for key, value in complete_tags.items()):
        raise ValueError("EKS bundle tags exceed AWS limits.")
    manifest = {"run_id": run, "account": caller["Account"], "region": session.region_name,
                "caller_arn": caller["Arn"], "created_at": executor.now(), "resources": []}
    subnet_index = 0
    for spec in ordered:
        item = {"key": spec.key, "id": None, "name": f"aws-resource-{uuid.uuid4()}",
                "type": spec.kind, "status": "PLANNED", "created": False,
                "dependencies": list(spec.dependencies), "ownership_tags": owner.copy(),
                "created_at": executor.now()}
        if spec is parent_spec:
            item["bundle_config"] = config.copy()
            item["external_role_evidence"] = role_ids
            item["client_request_token"] = str(uuid.uuid4())
        else:
            item["managed_parent"] = parent_spec.key
            if spec.kind == "subnet":
                item.update(availability_zone=zones[subnet_index], cidr_block=f"10.0.{subnet_index + 1}.0/24")
                subnet_index += 1
        manifest["resources"].append(item)
    parent, _ = _graph(manifest)
    manifests.save(root, manifest)
    print(f"Account: {caller['Account']}\nARN: {caller['Arn']}\nRegion: {session.region_name}\nRun ID: {run}")
    by_key = {item["key"]: item for item in manifest["resources"]}
    for item in manifest["resources"]:
        for key in item["dependencies"]:
            executor.verify(session, manifest, by_key[key])
        deps = {key: Dependency(by_key[key]["type"], by_key[key]["id"]) for key in item["dependencies"]}
        handler = executor.handler_for(item["type"])
        if item is parent and verify_roles(session, config["role_arn"]) != role_ids:
            raise ValueError("An EKS prerequisite role changed before cluster creation.")
        executor.guard(session)
        item["status"] = "CREATING"
        manifests.save(root, manifest)
        if item is parent:
            receipt = handler.create_configured(session, item["name"], {**tags, **owner}, deps,
                                                config, item["client_request_token"])
        elif item["type"] == "subnet":
            receipt = handler.create_in_zone(session, item["name"], {**tags, **owner}, deps,
                                             item["availability_zone"], item["cidr_block"])
        else:
            receipt = handler.create(session, item["name"], {**tags, **owner}, deps)
        _save_receipt(root, manifest, item, receipt)
        if item is parent:
            _wait_active(session, handler, item)
            executor.verify(session, manifest, item, statuses=("UNVERIFIED",))
            group, enis = _network(session, handler, item)
            item["generated_children"] = {"security_group": group["GroupId"], "network_interfaces": enis}
            manifests.save(root, manifest)
        else:
            initialize = getattr(handler, "initialize", None)
            if initialize:
                actual = handler.read_tags(session, item["id"])
                if any(actual.get(key) != value for key, value in owner.items()):
                    raise ValueError("Network ownership changed before initialization.")
                executor.guard(session)
                initialize(session, item["id"], item["creation_identity"], deps)
                item["initialized"] = True
                manifests.save(root, manifest)
            executor.verify(session, manifest, item, statuses=("UNVERIFIED",))
            if item["type"] == "vpc":
                ec2 = session.client("ec2", config=_RETRIES)
                item["dns_hostnames_pending"] = True
                manifests.save(root, manifest)
                executor.guard(session)
                ec2.modify_vpc_attribute(VpcId=item["id"], EnableDnsHostnames={"Value": True})
                for attribute in ("enableDnsHostnames", "enableDnsSupport"):
                    response = ec2.describe_vpc_attribute(VpcId=item["id"], Attribute=attribute)
                    if response.get(attribute[0].upper() + attribute[1:], {}).get("Value") is not True:
                        raise ValueError("EKS VPC DNS prerequisites could not be verified.")
                vpcs = ec2.describe_vpcs(VpcIds=[item["id"]]).get("Vpcs")
                if not isinstance(vpcs, list) or len(vpcs) != 1 or \
                        vpcs[0].get("VpcId") != item["id"] or not vpcs[0].get("DhcpOptionsId"):
                    raise ValueError("EKS VPC DHCP options could not be verified.")
                dhcp = ec2.describe_dhcp_options(
                    DhcpOptionsIds=[vpcs[0]["DhcpOptionsId"]]).get("DhcpOptions")
                if not isinstance(dhcp, list) or len(dhcp) != 1 or \
                        dhcp[0].get("DhcpOptionsId") != vpcs[0]["DhcpOptionsId"] or not any(
                            config.get("Key") == "domain-name-servers" and
                            any(value.get("Value") == "AmazonProvidedDNS"
                                for value in config.get("Values", []))
                            for config in dhcp[0].get("DhcpConfigurations", [])):
                    raise ValueError("EKS VPC requires AmazonProvidedDNS in its DHCP options.")
                item.pop("dns_hostnames_pending")
                manifests.save(root, manifest)
        item["status"] = "ACTIVE"
        manifests.save(root, manifest)
    return run


def _no_external_dependencies(session, parent, handler):
    name = handler.name(session, parent["id"])
    client = handler.client(session)
    for operation, field in (("list_nodegroups", "nodegroups"),
                             ("list_fargate_profiles", "fargateProfileNames"),
                             ("list_addons", "addons"), ("list_capabilities", "capabilities")):
        token = None
        seen = set()
        for _ in range(100):
            params = {"clusterName": name}
            if token:
                params["nextToken"] = token
            response = getattr(client, operation)(**params)
            items = response.get(field)
            if not isinstance(items, list):
                raise ValueError("EKS dependent-resource listing is malformed.")
            if items:
                raise ValueError("Untracked EKS dependent resources block deletion.")
            token = response.get("nextToken")
            if not token:
                break
            if not isinstance(token, str) or token in seen:
                raise ValueError("EKS dependent-resource pagination is invalid.")
            seen.add(token)
        else:
            raise ValueError("EKS dependent-resource pagination exceeded its limit.")


def _generated_absent(session, parent):
    generated = parent.get("generated_children")
    if not isinstance(generated, dict) or set(generated) != {"security_group", "network_interfaces"} or \
            not isinstance(generated["security_group"], str) or \
            not generated["security_group"].startswith("sg-") or \
            not isinstance(generated["network_interfaces"], list) or not generated["network_interfaces"] or \
            any(not isinstance(eni, str) or not eni.startswith("eni-") for eni in generated["network_interfaces"]):
        raise ValueError("EKS generated-resource evidence is incomplete.")
    ec2 = session.client("ec2", config=_RETRIES)
    checks = [("describe_security_groups", "GroupIds", generated["security_group"], "InvalidGroup.NotFound")]
    checks.extend(("describe_network_interfaces", "NetworkInterfaceIds", eni, "InvalidNetworkInterfaceID.NotFound")
                  for eni in generated["network_interfaces"])
    for operation, argument, value, not_found in checks:
        try:
            response = getattr(ec2, operation)(**{argument: [value]})
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == not_found:
                continue
            raise
        key = "SecurityGroups" if operation == "describe_security_groups" else "NetworkInterfaces"
        if not isinstance(response.get(key), list):
            raise ValueError("EKS generated-resource absence is unverified.")
        if response[key]:
            return False
    return True


def _record_absence(root, manifest, item):
    stamp = datetime.fromisoformat(executor.now())
    first = item.get("absence_first_at")
    last = item.get("absence_last_at")
    count = item.get("absence_observations", 0)
    if first is None and last is None and count == 0:
        first = last = stamp
        count = 1
    else:
        if not isinstance(first, str) or not isinstance(last, str) or type(count) is not int or count < 1:
            raise ValueError("EKS deletion observation evidence is invalid.")
        first, last = datetime.fromisoformat(first), datetime.fromisoformat(last)
        if first.utcoffset() is None or last.utcoffset() is None or stamp < last or last < first:
            raise ValueError("EKS deletion observation timestamps are invalid.")
        if (stamp - last).total_seconds() >= 60:
            last, count = stamp, count + 1
    item.update(absence_first_at=first.isoformat(), absence_last_at=last.isoformat(),
                absence_observations=count)
    manifests.save(root, manifest)
    return executor.asg_absence_observed(item)


def _wait_absent(session, root, manifest, parent, item):
    deadline = executor.monotonic() + 1200
    handler = executor.handler_for(item["type"])
    parent_handler = executor.handler_for(KIND)
    while True:
        if item is not parent and parent["status"] != "CANCELLED" and (
                parent_handler.exists(session, parent["id"]) or not _generated_absent(session, parent)):
            raise ValueError("EKS cluster or generated network remains present; cleanup is blocked.")
        absent = not handler.exists(session, item["id"])
        if item is parent and absent:
            absent = _generated_absent(session, parent)
        if absent:
            if _record_absence(root, manifest, item):
                return
        elif item.get("absence_observations"):
            for key in ("absence_first_at", "absence_last_at", "absence_observations"):
                item.pop(key, None)
            manifests.save(root, manifest)
        remaining = deadline - executor.monotonic()
        if remaining <= 0:
            raise ValueError("EKS deletion remains pending; use status --recover.")
        executor.sleep(min(60, remaining))


def change(session, root, manifest, selected, operation, changes, dry_run):
    manifest = manifests.load(root, manifest["run_id"])
    parent, children = _graph(manifest)
    if {item.get("key") for item in selected} != {item["key"] for item in manifest["resources"]} or \
            len(selected) != len(manifest["resources"]):
        raise ValueError("Select the complete EKS bundle.")
    if manifest.get("account") != executor.guard(session).get("Account") or \
            manifest.get("region") != session.region_name:
        raise ValueError("EKS manifest account or region does not match.")
    if operation not in ("tag", "delete"):
        raise ValueError("Invalid EKS operation.")
    if operation == "tag":
        if any(item["status"] != "ACTIVE" for item in manifest["resources"]):
            raise ValueError("EKS bundle is not fully active.")
        for item in manifest["resources"]:
            executor.verify(session, manifest, item)
        group, enis = _network(session, executor.handler_for(KIND), parent)
        if parent.get("generated_children") != {"security_group": group["GroupId"], "network_interfaces": enis}:
            raise ValueError("EKS-generated network changed; investigate before tagging.")
        if dry_run:
            return
        handler = executor.verify(session, manifest, parent)
        parent.update(status="TAG_PENDING", pending_tags=changes)
        manifests.save(root, manifest)
        executor.guard(session)
        handler.update_tags(session, parent["id"], changes)
        actual = handler.read_tags(session, parent["id"])
        if any((key in actual if value is None else actual.get(key) != value)
               for key, value in changes.items()):
            raise ValueError("EKS tag outcome is unverified.")
        executor.verify(session, manifest, parent, statuses=("TAG_PENDING",))
        parent["status"] = "ACTIVE"
        del parent["pending_tags"]
        manifests.save(root, manifest)
        return
    if parent["status"] == "ACTIVE":
        for item in manifest["resources"]:
            executor.verify(session, manifest, item)
        handler = executor.handler_for(KIND)
        group, enis = _network(session, handler, parent)
        if parent.get("generated_children") != {"security_group": group["GroupId"], "network_interfaces": enis}:
            raise ValueError("EKS-generated network changed; investigate before deletion.")
        _no_external_dependencies(session, parent, handler)
        if dry_run:
            return
        executor.verify(session, manifest, parent)
        parent.update(status="DELETE_PENDING", delete_verified=True)
        manifests.save(root, manifest)
        executor.guard(session)
        handler.delete(session, parent["id"])
        parent["delete_acknowledged"] = True
        manifests.save(root, manifest)
    elif parent["status"] == "CANCELLED":
        if parent.get("id") is not None or parent.get("created") is not False or any(
                item["status"] not in ("ACTIVE", "CANCELLED", "DELETE_PENDING", "DELETION_ASSUMED")
                for item in children):
            raise ValueError("EKS creation outcome is uncertain; investigate before cleanup.")
    elif parent["status"] not in ("DELETE_PENDING", "BUNDLE_CLEANUP_PENDING"):
        raise ValueError("EKS creation or deletion is uncertain; investigate before cleanup.")
    if parent["status"] != "CANCELLED" and (
            parent.get("delete_verified") is not True or parent.get("delete_acknowledged") is not True):
        raise ValueError("EKS delete outcome is unknown; do not retry.")
    if dry_run:
        return
    if parent["status"] == "DELETE_PENDING":
        _wait_absent(session, root, manifest, parent, parent)
        parent["status"] = "BUNDLE_CLEANUP_PENDING"
        manifests.save(root, manifest)
    if parent["status"] != "CANCELLED" and not executor.asg_absence_observed(parent):
        raise ValueError("EKS cluster absence evidence is incomplete.")
    for item in reversed(children):
        if item["status"] == "CANCELLED":
            if item.get("id") is not None or item.get("created") is not False:
                raise ValueError("Cancelled EKS network child has uncertain creation evidence.")
            continue
        if item["status"] == "DELETION_ASSUMED":
            if not executor.asg_absence_observed(item) or executor.handler_for(item["type"]).exists(session, item["id"]):
                raise ValueError("A network child is present or its deletion is unverified.")
            continue
        if item["status"] == "ACTIVE":
            if parent["status"] != "CANCELLED" and (
                    executor.handler_for(KIND).exists(session, parent["id"]) or not _generated_absent(session, parent)):
                raise ValueError("EKS-generated network cleanup is incomplete.")
            handler = executor.verify(session, manifest, item)
            item.update(status="DELETE_PENDING", delete_verified=True)
            manifests.save(root, manifest)
            executor.guard(session)
            handler.delete(session, item["id"])
            item["delete_acknowledged"] = True
            manifests.save(root, manifest)
        if item["status"] != "DELETE_PENDING" or item.get("delete_verified") is not True or \
                item.get("delete_acknowledged") is not True:
            raise ValueError("EKS network child deletion is uncertain.")
        _wait_absent(session, root, manifest, parent, item)
        item["status"] = "DELETION_ASSUMED"
        manifests.save(root, manifest)
    if (parent["status"] != "CANCELLED" and (
            executor.handler_for(KIND).exists(session, parent["id"]) or not _generated_absent(session, parent))) or \
            any(item["status"] != "CANCELLED" and (
                item["status"] != "DELETION_ASSUMED" or not executor.asg_absence_observed(item) or
                executor.handler_for(item["type"]).exists(session, item["id"])) for item in children):
        raise ValueError("EKS bundle absence changed; cleanup remains unverified.")
    if parent["status"] != "CANCELLED":
        parent["status"] = "DELETION_ASSUMED"
    manifests.save(root, manifest)


def recover(session, root, manifest):
    parent, children = _graph(manifest)
    if manifest.get("account") != executor.guard(session).get("Account") or \
            manifest.get("region") != session.region_name:
        raise ValueError("EKS manifest account or region does not match.")
    results = []
    unresolved = False
    for item in (parent, *children):
        label = item.get("id") or item["key"]
        if item["status"] == "PLANNED":
            if item.get("id") is not None or item.get("created") is not False:
                raise ValueError("Unstarted EKS resource evidence is invalid.")
            item["status"] = "CANCELLED"
            manifests.save(root, manifest)
            results.append(f"{label}: unstarted operation cancelled")
        elif item["status"] == "TAG_PENDING":
            changes = item.get("pending_tags")
            if not isinstance(changes, dict) or not changes:
                raise ValueError("EKS pending tag evidence is invalid.")
            handler = executor.verify(session, manifest, item, statuses=("TAG_PENDING",))
            actual = handler.read_tags(session, item["id"])
            if any((key in actual if value is None else actual.get(key) != value)
                   for key, value in changes.items()):
                results.append(f"{label}: tag outcome unverified; investigate")
                unresolved = True
                continue
            item["status"] = "ACTIVE"
            del item["pending_tags"]
            manifests.save(root, manifest)
            results.append(f"{label}: tag readback verified")
        elif item["status"] in ("CREATING", "UNVERIFIED", "DELETE_PENDING", "BUNDLE_CLEANUP_PENDING"):
            results.append(f"{label}: pending; investigate or repeat delete if acknowledged")
            unresolved = True
    if parent["status"] == "CANCELLED" and any(item["status"] == "ACTIVE" for item in children):
        results.append("Unstarted EKS cluster has tracked network children; repeat delete to clean them up")
        unresolved = True
    return results, unresolved
