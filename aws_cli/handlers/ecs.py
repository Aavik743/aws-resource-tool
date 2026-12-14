"""Fail-closed handlers for disposable ECS resources."""

import json
import re
from collections import Counter
from datetime import datetime
from urllib.parse import unquote

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency

_RETRIES = Config(retries={"total_max_attempts": 1})
_ACCOUNT = "325880643273"
_TASK_ROLE = "ecs-tasks.amazonaws.com"
_SERVICE_ROLE_ARN = (
    f"arn:aws:iam::{_ACCOUNT}:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS"
)
_EXECUTION_ACTIONS = {
    "ecr:GetAuthorizationToken": "*",
    "ecr:BatchGetImage": None,
    "ecr:GetDownloadUrlForLayer": None,
    "ecr:BatchCheckLayerAvailability": None,
}
_REQUIRED_EXECUTION_ACTIONS = {
    "ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"
}


class ECSDeleteRejected(ValueError):
    """AWS definitively rejected a task-definition deletion request."""


def _encoded(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _read_identity(identity: str) -> dict:
    try:
        value = json.loads(identity)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("ECS creation identity is malformed.") from exc
    if not isinstance(value, dict):
        raise ValueError("ECS creation identity is malformed.")
    return value


def _tag_values(tags: dict[str, str]) -> dict[str, str]:
    if not isinstance(tags, dict):
        raise ValueError("ECS tags must be a mapping.")
    result = {}
    for key, value in tags.items():
        if not isinstance(key, str) or not key or not isinstance(value, str):
            raise ValueError("ECS tag keys and values must be nonempty strings.")
        result[key] = value
    return result


def _tag_list(tags: dict[str, str], name: str | None = None) -> list[dict]:
    values = _tag_values(tags)
    if name is not None:
        if "name" in values and values["name"] != name:
            raise ValueError("The ECS name tag is reserved for the resource name.")
        values["name"] = name
    return [{"key": key, "value": value} for key, value in sorted(values.items())]


def _parse_arn(session, resource_id: str, kind: str) -> tuple[str, ...]:
    region = getattr(session, "region_name", None)
    if not isinstance(region, str) or not region:
        raise ValueError("An AWS region is required for ECS resources.")
    patterns = {
        "cluster": rf"arn:aws:ecs:{re.escape(region)}:{_ACCOUNT}:cluster/([A-Za-z0-9_-]+)",
        "service": rf"arn:aws:ecs:{re.escape(region)}:{_ACCOUNT}:service/([A-Za-z0-9_-]+)/([A-Za-z0-9_-]+)",
        "task-definition": rf"arn:aws:ecs:{re.escape(region)}:{_ACCOUNT}:task-definition/([A-Za-z0-9_-]+):([1-9][0-9]*)",
    }
    match = re.fullmatch(patterns[kind], resource_id) if isinstance(resource_id, str) else None
    if match is None:
        raise ValueError(f"ECS {kind} ARN does not match the allowed account and region.")
    return match.groups()


def _dependencies(dependencies: dict[str, Dependency], kinds: list[str]) -> dict[str, list[str]]:
    if not isinstance(dependencies, dict):
        raise ValueError("ECS dependencies must be a mapping.")
    values = list(dependencies.values())
    if Counter(item.kind for item in values if isinstance(item, Dependency)) != Counter(kinds) or \
            len(values) != len(kinds) or any(
                not isinstance(item, Dependency) or not isinstance(item.resource_id, str) or
                not item.resource_id for item in values
            ):
        raise ValueError("The ECS dependencies are incomplete or invalid.")
    result: dict[str, list[str]] = {}
    for item in values:
        result.setdefault(item.kind, []).append(item.resource_id)
    return result


def _parse_document(document) -> dict:
    if isinstance(document, str):
        try:
            parsed = json.loads(document)
        except json.JSONDecodeError:
            try:
                parsed = json.loads(unquote(document))
            except json.JSONDecodeError as exc:
                raise ValueError("An IAM policy document is malformed.") from exc
    elif isinstance(document, dict):
        parsed = document
    else:
        raise ValueError("An IAM policy document is malformed.")
    if not isinstance(parsed, dict) or set(parsed) - {"Version", "Statement", "Id"}:
        raise ValueError("An IAM policy document has an unsupported shape.")
    if "Version" in parsed and not isinstance(parsed["Version"], str) or \
            "Id" in parsed and not isinstance(parsed["Id"], str):
        raise ValueError("An IAM policy document has malformed metadata.")
    statements = parsed.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise ValueError("An IAM policy document has no valid statements.")
    parsed["Statement"] = statements
    return parsed


def _validate_condition(condition) -> None:
    if not isinstance(condition, dict) or any(
            not isinstance(operator, str) or not operator or not isinstance(values, dict) or
            any(not isinstance(key, str) or
                not isinstance(value, (str, bool, int, list)) or
                isinstance(value, list) and not all(
                    isinstance(item, (str, bool, int)) for item in value)
                for key, value in values.items())
            for operator, values in condition.items()):
        raise ValueError("An IAM policy condition has an unsupported shape.")


def _policy_statements(document) -> list[dict]:
    parsed = _parse_document(document)
    result = []
    allowed_keys = {"Sid", "Effect", "Action", "Resource", "Condition"}
    for statement in parsed["Statement"]:
        if not isinstance(statement, dict) or set(statement) - allowed_keys or \
                "NotAction" in statement or "NotResource" in statement:
            raise ValueError("An IAM policy statement has an unsupported shape.")
        if statement.get("Effect") not in ("Allow", "Deny"):
            raise ValueError("An IAM policy statement has an invalid effect.")
        if "Action" not in statement or "Resource" not in statement:
            raise ValueError("An IAM policy statement is missing Action or Resource.")
        if "Sid" in statement and not isinstance(statement["Sid"], str):
            raise ValueError("An IAM policy statement identifier is malformed.")
        if "Condition" in statement:
            _validate_condition(statement["Condition"])
        result.append(statement)
    return result


def _strings(value, label: str) -> set[str]:
    if isinstance(value, str) and value:
        return {value}
    if isinstance(value, list) and value and all(isinstance(item, str) and item for item in value):
        if len(set(value)) != len(value):
            raise ValueError(f"{label} contains duplicates.")
        return set(value)
    raise ValueError(f"{label} has an unsupported shape.")


def _role_name(role_arn: str) -> str:
    match = re.fullmatch(
        rf"arn:aws:iam::{_ACCOUNT}:role/(?:[A-Za-z0-9+=,.@_-]+/)*"
        r"(aws-resource-ecs-[A-Za-z0-9+=,.@_-]+)",
        role_arn if isinstance(role_arn, str) else "",
    )
    if match is None:
        raise ValueError("ECS task roles must be allowed-account aws-resource-ecs-* roles.")
    return match.group(1)


def _trust_role(session, arn: str) -> tuple[str, dict]:
    name = _role_name(arn)
    role = session.client("iam", config=_RETRIES).get_role(RoleName=name).get("Role")
    if not isinstance(role, dict) or role.get("Arn") != arn or role.get("RoleName") != name:
        raise ValueError("The exact ECS task role could not be verified.")
    policy = _parse_document(role.get("AssumeRolePolicyDocument"))
    allowed_keys = {"Sid", "Effect", "Principal", "Action", "Condition"}
    for statement in policy["Statement"]:
        if not isinstance(statement, dict) or set(statement) - allowed_keys:
            raise ValueError("An ECS task role trust statement has an unsupported shape.")
        if statement.get("Effect") == "Deny":
            if "Principal" not in statement or "Action" not in statement:
                raise ValueError("An ECS task role trust denial is malformed.")
            _strings(statement["Action"], "Trust actions")
            principal = statement["Principal"]
            if not isinstance(principal, dict) or set(principal) - {"Service", "AWS", "Federated"}:
                raise ValueError("An ECS task role trust principal is malformed.")
            if "Condition" in statement:
                _validate_condition(statement["Condition"])
            continue
        if statement.get("Effect") != "Allow" or \
                _strings(statement.get("Action"), "Trust actions") != {"sts:AssumeRole"}:
            raise ValueError("ECS task roles may only allow sts:AssumeRole to ECS tasks.")
        principal = statement.get("Principal")
        if not isinstance(principal, dict) or set(principal) != {"Service"} or \
                _strings(principal.get("Service"), "Trust service") != {_TASK_ROLE}:
            raise ValueError("ECS task role trust may only name ecs-tasks.amazonaws.com.")
        if "Condition" in statement and not isinstance(statement["Condition"], dict):
            raise ValueError("An ECS task role trust condition is malformed.")
        if "Condition" in statement:
            _validate_condition(statement["Condition"])
    if not any(item.get("Effect") == "Allow" for item in policy["Statement"]):
        raise ValueError("The ECS task role trust policy has no ECS task allow.")
    return name, role


def _paged_items(client, operation: str, key: str, **params) -> list:
    items = []
    marker = None
    seen = set()
    while True:
        request = dict(params)
        if marker:
            request["Marker"] = marker
        response = getattr(client, operation)(**request)
        page = response.get(key)
        if not isinstance(page, list):
            raise ValueError(f"IAM {operation} returned a malformed page.")
        items.extend(page)
        truncated = response.get("IsTruncated", False)
        if not isinstance(truncated, bool):
            raise ValueError(f"IAM {operation} pagination is malformed.")
        if not truncated:
            return items
        marker = response.get("Marker")
        if not isinstance(marker, str) or not marker or marker in seen:
            raise ValueError(f"IAM {operation} pagination is incomplete.")
        seen.add(marker)


def _role_permissions(session, role_name: str) -> tuple[list[dict], list[dict]]:
    iam = session.client("iam", config=_RETRIES)
    attached = _paged_items(iam, "list_attached_role_policies", "AttachedPolicies",
                            RoleName=role_name)
    inline_names = _paged_items(iam, "list_role_policies", "PolicyNames", RoleName=role_name)
    if not all(isinstance(item, dict) and isinstance(item.get("PolicyArn"), str)
               for item in attached) or len({item["PolicyArn"] for item in attached}) != len(attached):
        raise ValueError("Attached IAM role policies could not be verified.")
    inline_documents = []
    for policy_name in inline_names:
        if not isinstance(policy_name, str) or not policy_name:
            raise ValueError("Inline IAM policy listing is malformed.")
        response = iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)
        policy = response.get("PolicyDocument")
        if policy is None:
            raise ValueError("An inline IAM role policy document is missing.")
        inline_documents.append(_parse_document(policy))
    managed_documents = []
    for attached_policy in attached:
        arn = attached_policy["PolicyArn"]
        response = iam.get_policy(PolicyArn=arn)
        policy = response.get("Policy")
        if not isinstance(policy, dict) or policy.get("Arn") != arn or \
                not isinstance(policy.get("DefaultVersionId"), str):
            raise ValueError("An attached IAM policy could not be verified.")
        version_id = policy["DefaultVersionId"]
        version_response = iam.get_policy_version(PolicyArn=arn, VersionId=version_id)
        version = version_response.get("PolicyVersion")
        if not isinstance(version, dict) or version.get("VersionId") != version_id or \
                version.get("IsDefaultVersion") is not True:
            raise ValueError("The default IAM policy version could not be verified.")
        managed_documents.append(_parse_document(version.get("Document")))
    return managed_documents, inline_documents


def _validate_trust_and_permissions(session, role_arn: str, image: dict | None) -> None:
    name, role = _trust_role(session, role_arn)
    boundary = role.get("PermissionsBoundary")
    if boundary is not None and (not isinstance(boundary, dict) or
                                 not isinstance(boundary.get("PermissionsBoundaryArn"), str)):
        raise ValueError("The role permissions boundary is malformed.")
    managed, inline = _role_permissions(session, name)
    if image is None:
        if managed or inline:
            raise ValueError("The ECS task role must have no attached or inline permissions.")
        return
    statements = []
    for document in [*managed, *inline]:
        statements.extend(_policy_statements(document))
    _validate_execution_policy({"Statement": statements}, image["repository_arn"])


def _validate_execution_policy(document: dict, repository_arn: str) -> None:
    statements = _policy_statements(document)
    unconditional = set()
    for statement in statements:
        actions = _strings(statement["Action"], "IAM actions")
        resources = _strings(statement["Resource"], "IAM resources")
        if "Condition" in statement and not isinstance(statement["Condition"], dict):
            raise ValueError("An IAM policy condition is malformed.")
        if statement["Effect"] == "Deny":
            continue
        if "Condition" in statement:
            raise ValueError("Conditional ECS execution-role allows are not supported.")
        for action in actions:
            if action not in _EXECUTION_ACTIONS:
                raise ValueError("The ECS execution role allows an unrelated or wildcard action.")
            expected_resource = _EXECUTION_ACTIONS[action] or repository_arn
            if resources != {expected_resource}:
                raise ValueError("The ECS execution role allows an action on an unrelated resource.")
            if action in _REQUIRED_EXECUTION_ACTIONS:
                unconditional.add(action)
    if not _REQUIRED_EXECUTION_ACTIONS.issubset(unconditional):
        raise ValueError("The execution role is missing unconditional ECR image pull permissions.")


def _image_config(config: dict, session_region: str | None = None) -> dict:
    allowed = {"image", "execution_role_arn", "task_role_arn",
               "accept_best_effort", "accept_best_effort_cleanup"}
    if not isinstance(config, dict) or set(config) - allowed or not {
            "image", "execution_role_arn", "task_role_arn"}.issubset(config):
        raise ValueError("Task definition config requires image and both task role ARNs.")
    uri = config["image"]
    risk_keys = {"accept_best_effort", "accept_best_effort_cleanup"}
    if risk_keys.intersection(config) and not risk_keys.issubset(config):
        raise ValueError("Both ECS identity and cleanup risk approvals are required.")
    for key in ("accept_best_effort", "accept_best_effort_cleanup"):
        if key in config and config[key] is not True:
            raise ValueError("ECS identity and cleanup risk approvals must be explicitly true.")
    match = re.fullmatch(
        r"325880643273\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com/"
        r"([a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*)"
        r"@(sha256:[0-9a-f]{64})",
        uri if isinstance(uri, str) else "",
    )
    if match is None:
        raise ValueError("Specify a same-account private ECR image by immutable SHA-256 digest.")
    region, repository, digest = match.groups()
    if session_region and region != session_region:
        raise ValueError("The private ECR image must be in the selected region.")
    roles = {key: value for key, value in config.items() if key.endswith("_role_arn")}
    for role_arn in roles.values():
        _role_name(role_arn)
    return {
        "image_uri": uri,
        "image_region": region,
        "repository": repository,
        "digest": digest,
        "repository_arn": f"arn:aws:ecr:{region}:{_ACCOUNT}:repository/{repository}",
        "execution_role_arn": config["execution_role_arn"],
        "task_role_arn": config["task_role_arn"],
    }


def _verify_image(session, image: dict) -> None:
    result = session.client("ecr", region_name=image["image_region"], config=_RETRIES).describe_images(
        registryId=_ACCOUNT,
        repositoryName=image["repository"],
        imageIds=[{"imageDigest": image["digest"]}],
    )
    details = result.get("imageDetails")
    if not isinstance(details, list) or len(details) != 1 or \
            not isinstance(details[0], dict) or details[0].get("imageDigest") != image["digest"] or \
            details[0].get("registryId") != _ACCOUNT or \
            details[0].get("repositoryName") != image["repository"] or \
            result.get("nextToken") is not None:
        raise ValueError("The exact private ECR image digest could not be verified.")


def _resource_tags(response: dict) -> dict[str, str]:
    tags = response.get("tags")
    if not isinstance(tags, list):
        raise ValueError("ECS tag readback is malformed.")
    result = {}
    for item in tags:
        if not isinstance(item, dict) or not isinstance(item.get("key"), str) or \
                not isinstance(item.get("value"), str) or item["key"] in result:
            raise ValueError("ECS tag readback is malformed.")
        result[item["key"]] = item["value"]
    return result


def _tag_resource(session, resource_id: str) -> dict[str, str]:
    _parse_resource_id(session, resource_id)
    return _resource_tags(session.client("ecs", config=_RETRIES).list_tags_for_resource(
        resourceArn=resource_id))


def _parse_resource_id(session, resource_id: str) -> tuple[str, ...]:
    if not isinstance(resource_id, str):
        raise ValueError("An ECS resource ARN is required.")
    for kind in ("cluster", "service", "task-definition"):
        try:
            return (kind, *_parse_arn(session, resource_id, kind))
        except ValueError:
            pass
    raise ValueError("ECS ARN does not match the allowed account and region.")


def _mutate_tags(session, resource_id: str, changes: dict[str, str | None]) -> None:
    before = _tag_resource(session, resource_id)
    normalized = {}
    for key, value in changes.items():
        if not isinstance(key, str) or not key:
            raise ValueError("ECS tag keys must be nonempty strings.")
        if value is not None and not isinstance(value, str):
            raise ValueError("ECS tag values must be strings or None.")
        normalized[key] = value
    client = session.client("ecs", config=_RETRIES)
    removals = sorted(key for key, value in normalized.items() if value is None)
    additions = [{"key": key, "value": value} for key, value in sorted(normalized.items())
                 if value is not None]
    if removals:
        client.untag_resource(resourceArn=resource_id, tagKeys=removals)
    if additions:
        client.tag_resource(resourceArn=resource_id, tags=additions)
    expected = dict(before)
    for key, value in normalized.items():
        if value is None:
            expected.pop(key, None)
        else:
            expected[key] = value
    if _tag_resource(session, resource_id) != expected:
        raise ValueError("ECS tag update readback did not match the requested changes.")


def _page(client, operation: str, result_key: str, **params) -> list:
    items = []
    token = None
    seen = set()
    while True:
        request = dict(params)
        if token:
            request["nextToken"] = token
        response = getattr(client, operation)(**request)
        page = response.get(result_key)
        if not isinstance(page, list):
            raise ValueError(f"ECS {operation} returned a malformed response.")
        items.extend(page)
        token = response.get("nextToken")
        if token is None:
            return items
        if not isinstance(token, str) or not token or token in seen:
            raise ValueError(f"ECS {operation} pagination is incomplete.")
        seen.add(token)


def _not_found_failure(response: dict, arn: str) -> bool:
    failures = response.get("failures")
    if not isinstance(failures, list):
        raise ValueError("ECS failure response is malformed.")
    if not failures:
        return False
    if len(failures) != 1 or not isinstance(failures[0], dict) or \
            failures[0].get("arn") != arn or failures[0].get("reason") != "MISSING":
        raise ValueError("ECS returned an unverified failure for the exact resource.")
    return True


def _aware_datetime(value) -> bool:
    return isinstance(value, datetime) and value.tzinfo is not None


def _empty_cluster_counts(cluster: dict) -> bool:
    counts = ("registeredContainerInstancesCount", "runningTasksCount", "pendingTasksCount")
    return all(isinstance(cluster.get(field), int) and not isinstance(cluster.get(field), bool) and
               cluster[field] == 0 for field in counts)


def _list_tasks(client, cluster: str, service_name: str | None = None) -> list[str]:
    result = []
    for status in ("RUNNING", "PENDING", "STOPPED"):
        params = {"cluster": cluster, "desiredStatus": status}
        if service_name is not None:
            params["serviceName"] = service_name
        values = _page(client, "list_tasks", "taskArns", **params)
        if not all(isinstance(value, str) for value in values):
            raise ValueError("ECS task listing contains malformed ARNs.")
        result.extend(values)
    if len(set(result)) != len(result):
        raise ValueError("ECS task listing returned duplicate ARNs.")
    return result


def _task_eni_ids(session, client, cluster: str, task_arns: list[str],
                  service_name: str | None,
                  previous: dict | None = None, checkpoint=None) -> tuple[bool, dict[str, list[str]]]:
    task_arns = sorted(set(task_arns))
    observed: dict[str, set[str]] = {}
    clear = True
    if previous is not None:
        if not isinstance(previous, dict) or set(previous) != {"tasks", "network_interfaces"} or \
                not isinstance(previous["tasks"], list) or \
                not isinstance(previous["network_interfaces"], list):
            raise ValueError("Recorded ECS task dependencies are malformed.")
        if any(not isinstance(eni_id, str) or
               re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id) is None
               for eni_id in previous["network_interfaces"]) or \
                len(set(previous["network_interfaces"])) != len(previous["network_interfaces"]):
            raise ValueError("Recorded ECS task ENIs are malformed.")
        for item in previous["tasks"]:
            if not isinstance(item, dict) or set(item) != {
                    "task_arn", "network_interface_ids", "service_name"} or \
                    not isinstance(item["network_interface_ids"], list):
                raise ValueError("Recorded ECS task dependencies are malformed.")
            task_arn = _parse_task_arn(session, item["task_arn"])
            if _parse_task_arn_cluster(task_arn) != cluster.rsplit("/", 1)[-1]:
                raise ValueError("A recorded ECS task belongs to a different cluster.")
            if service_name is not None and not _task_matches_service(task_arn, previous, service_name):
                raise ValueError("A recorded ECS task does not belong to the tracked service.")
            ids = set(item["network_interface_ids"])
            if any(not isinstance(eni_id, str) or
                   re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id) is None for eni_id in ids):
                raise ValueError("A recorded ECS task ENI is malformed.")
            observed.setdefault(task_arn, set()).update(ids)
        if set(previous["network_interfaces"]) != {
                eni_id for values in observed.values() for eni_id in values}:
            raise ValueError("Recorded ECS task ENI relationships are inconsistent.")
    for offset in range(0, len(task_arns), 100):
        batch = task_arns[offset:offset + 100]
        for arn in batch:
            _parse_task_arn(session, arn)
        response = client.describe_tasks(cluster=cluster, tasks=batch)
        tasks = response.get("tasks")
        failures = response.get("failures")
        if not isinstance(tasks, list) or not isinstance(failures, list):
            raise ValueError("ECS task description is malformed.")
        returned = set()
        for task in tasks:
            if not isinstance(task, dict) or task.get("taskArn") not in batch or \
                    task.get("clusterArn") != cluster:
                raise ValueError("ECS returned a different task or cluster.")
            arn = task["taskArn"]
            returned.add(arn)
            if service_name is not None and task.get("group") != f"service:{service_name}":
                raise ValueError("A task does not belong to the exact tracked ECS service.")
            if task.get("lastStatus") != "STOPPED" or task.get("desiredStatus") != "STOPPED":
                clear = False
            attachments = task.get("attachments")
            if not isinstance(attachments, list):
                raise ValueError("ECS task attachments are malformed.")
            task_enis = observed.setdefault(arn, set())
            for attachment in attachments:
                if not isinstance(attachment, dict) or \
                        attachment.get("type") != "ElasticNetworkInterface":
                    raise ValueError("ECS task has an unrecognized network attachment.")
                details = attachment.get("details")
                if not isinstance(details, list):
                    raise ValueError("ECS task ENI attachment details are malformed.")
                attachment_enis = []
                for detail in details:
                    if not isinstance(detail, dict) or not isinstance(detail.get("name"), str) or \
                            not isinstance(detail.get("value"), str):
                        raise ValueError("ECS task ENI attachment detail is malformed.")
                    if detail["name"] == "networkInterfaceId":
                        eni_id = detail["value"]
                        if not re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id):
                            raise ValueError("ECS returned an invalid ENI identifier.")
                        task_enis.add(eni_id)
                        attachment_enis.append(eni_id)
                if len(attachment_enis) != 1:
                    raise ValueError("ECS task ENI attachment has no exact interface identifier.")
        for failure in failures:
            if not isinstance(failure, dict) or failure.get("arn") not in batch or \
                    failure.get("reason") != "MISSING":
                raise ValueError("ECS returned an unverified task-description failure.")
            returned.add(failure["arn"])
            observed.setdefault(failure["arn"], set())
        if returned != set(batch):
            raise ValueError("ECS task description omitted an unverified task.")
    if checkpoint is not None:
        checkpoint({arn: sorted(eni_ids) for arn, eni_ids in observed.items()})
    for eni_ids in observed.values():
        for eni_id in eni_ids:
            ec2 = session.client("ec2", region_name=session.region_name, config=_RETRIES)
            try:
                response = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])
            except ClientError as exc:
                error = exc.response.get("Error", {})
                if error.get("Code") == "InvalidNetworkInterfaceID.NotFound" and \
                        eni_id in error.get("Message", ""):
                    continue
                raise
            interfaces = response.get("NetworkInterfaces")
            if not isinstance(interfaces, list) or any(
                    not isinstance(item, dict) or item.get("NetworkInterfaceId") != eni_id
                    for item in interfaces):
                raise ValueError("EC2 returned malformed ENI deletion evidence.")
            if interfaces:
                clear = False
    normalized = {arn: sorted(eni_ids) for arn, eni_ids in observed.items()}
    return clear, normalized


def _parse_task_arn_cluster(task_arn: str) -> str:
    return task_arn.rsplit("/", 1)[0].rsplit("/", 1)[-1]


def _task_matches_service(task_arn: str, previous: dict, service_name: str) -> bool:
    return any(item.get("task_arn") == task_arn and item.get("service_name") == service_name
               for item in previous.get("tasks", []))


def _parse_task_arn(session, arn: str) -> str:
    region = getattr(session, "region_name", None)
    if not isinstance(arn, str) or not re.fullmatch(
            rf"arn:aws:ecs:{re.escape(region or '')}:{_ACCOUNT}:task/[A-Za-z0-9_-]+/[0-9a-f-]+",
            arn):
        raise ValueError("ECS task ARN does not match the allowed account and region.")
    return arn


def _ownership_tags_match(session, resource_id: str,
                          ownership_tags: dict[str, str] | None) -> bool:
    if ownership_tags is None:
        return True
    if not isinstance(ownership_tags, dict):
        raise ValueError("ECS ownership tags are malformed.")
    actual = _tag_resource(session, resource_id)
    return all(isinstance(key, str) and actual.get(key) == value
               for key, value in ownership_tags.items())


class ECSClusterHandler:
    @staticmethod
    def client(session):
        return session.client("ecs", config=_RETRIES)

    @staticmethod
    def verify_prerequisites(session) -> None:
        role = session.client("iam", config=_RETRIES).get_role(RoleName="AWSServiceRoleForECS").get("Role")
        if not isinstance(role, dict) or role.get("RoleName") != "AWSServiceRoleForECS" or \
                role.get("Arn") != _SERVICE_ROLE_ARN:
            raise ValueError("The existing ECS service-linked role could not be verified.")

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if kinds:
            raise ValueError("An ECS cluster does not accept dependencies.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies or not isinstance(name, str) or \
                re.fullmatch(r"[A-Za-z0-9_-]+", name) is None:
            raise ValueError("An ECS cluster requires a name and no dependencies.")
        response = self.client(session).create_cluster(
            clusterName=name, tags=_tag_list(tags, name))
        cluster = response.get("cluster")
        request_id = response.get("ResponseMetadata", {}).get("RequestId")
        expected = f"arn:aws:ecs:{session.region_name}:{_ACCOUNT}:cluster/{name}"
        resource_id = cluster.get("clusterArn") if isinstance(cluster, dict) else None
        if not isinstance(resource_id, str) or not resource_id:
            raise ValueError("CreateCluster returned no resource ID; outcome remains uncertain.")
        if resource_id != expected or cluster.get("clusterName") != name or \
                not isinstance(request_id, str) or not request_id:
            return CreatedResource(resource_id, "")
        if cluster.get("capacityProviders", []) != [] or \
                cluster.get("defaultCapacityProviderStrategy", []) != []:
            return CreatedResource(resource_id, "")
        return CreatedResource(expected, _encoded({
            "arn": expected, "name": name, "request_id": request_id,
        }))

    def _cluster(self, session, resource_id: str) -> dict | None:
        _parse_arn(session, resource_id, "cluster")
        response = self.client(session).describe_clusters(clusters=[resource_id])
        clusters = response.get("clusters")
        if not isinstance(clusters, list):
            raise ValueError("ECS cluster description is malformed.")
        missing = _not_found_failure(response, resource_id)
        if not clusters:
            if missing:
                return None
            raise ValueError("ECS did not return the exact cluster or a documented MISSING failure.")
        if missing or len(clusters) != 1 or not isinstance(clusters[0], dict) or \
                clusters[0].get("clusterArn") != resource_id:
            raise ValueError("ECS returned an inexact cluster description.")
        return clusters[0]

    @staticmethod
    def _safe_cluster(cluster: dict) -> bool:
        return cluster.get("status") == "ACTIVE" and \
            _empty_cluster_counts(cluster) and \
            isinstance(cluster.get("capacityProviders"), list) and cluster["capacityProviders"] == [] and \
            isinstance(cluster.get("defaultCapacityProviderStrategy"), list) and \
            cluster["defaultCapacityProviderStrategy"] == []

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _read_identity(identity)
        cluster = self._cluster(session, resource_id)
        return set(expected) == {"arn", "name", "request_id"} and \
            expected.get("arn") == resource_id and expected.get("name") == _parse_arn(
                session, resource_id, "cluster")[0] and isinstance(expected.get("request_id"), str) and \
            bool(expected["request_id"]) and cluster is not None and self._safe_cluster(cluster)

    def matches_deletion_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _read_identity(identity)
        cluster = self._cluster(session, resource_id)
        return set(expected) == {"arn", "name", "request_id"} and expected.get("arn") == resource_id and \
            expected.get("name") == _parse_arn(session, resource_id, "cluster")[0] and \
            bool(expected.get("request_id")) and cluster is not None and \
            cluster.get("status") in ("ACTIVE", "INACTIVE") and \
            _empty_cluster_counts(cluster)

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        if self._cluster(session, resource_id) is None:
            raise ValueError("The tracked ECS cluster is absent.")
        return _tag_resource(session, resource_id)

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        cluster = self._cluster(session, resource_id)
        if cluster is None or cluster.get("status") != "ACTIVE":
            raise ValueError("Only an active ECS cluster may be tagged.")
        _mutate_tags(session, resource_id, changes)

    def exists(self, session, resource_id: str) -> bool:
        return self._cluster(session, resource_id) is not None

    def delete(self, session, resource_id: str) -> None:
        cluster = self._cluster(session, resource_id)
        if cluster is None:
            raise ValueError("The exact ECS cluster is already absent.")
        if not self._safe_cluster(cluster):
            raise ValueError("Refusing to delete an ECS cluster with tasks, capacity, or instances.")
        client = self.client(session)
        services = _page(client, "list_services", "serviceArns", cluster=resource_id)
        if services:
            raise ValueError("Refusing to delete an ECS cluster with services.")
        instances = []
        for status in ("ACTIVE", "DRAINING", "REGISTERING", "DEREGISTERING", "REGISTRATION_FAILED"):
            instances.extend(_page(client, "list_container_instances", "containerInstanceArns",
                                   cluster=resource_id, status=status))
        if instances:
            raise ValueError("Refusing to delete an ECS cluster with registered container instances.")
        tasks = _list_tasks(client, resource_id)
        if tasks:
            clear, _ = _task_eni_ids(session, client, resource_id, tasks, None)
            if not clear:
                raise ValueError("Refusing to delete an ECS cluster with task or ENI dependencies.")
        result = client.delete_cluster(cluster=resource_id)
        deleted = result.get("cluster")
        if not isinstance(deleted, dict) or deleted.get("clusterArn") != resource_id or \
                deleted.get("status") != "INACTIVE":
            raise ValueError("DeleteCluster returned an unverified response.")

    def deletion_observation(self, session, resource_id: str, identity: str | None = None,
                             ownership_tags: dict[str, str] | None = None) -> bool:
        expected = _read_identity(identity) if identity is not None else {}
        if expected and (set(expected) != {"arn", "name", "request_id"} or
                         expected.get("arn") != resource_id or
                         expected.get("name") != _parse_arn(session, resource_id, "cluster")[0] or
                         not isinstance(expected.get("request_id"), str) or not expected["request_id"]):
            return False
        cluster = self._cluster(session, resource_id)
        if cluster is not None:
            # ECS no longer exposes tags for an INACTIVE cluster.
            if cluster.get("status") != "INACTIVE" or not _empty_cluster_counts(cluster):
                return False
        client = self.client(session)
        try:
            services = _page(client, "list_services", "serviceArns", cluster=resource_id)
        except ClientError as exc:
            if (cluster is None or cluster.get("status") == "INACTIVE") and \
                    exc.response.get("Error", {}).get("Code") in (
                    "ClusterNotFoundException", "ClusterNotFound"):
                services = []
            else:
                raise
        if services:
            return False
        instances = []
        try:
            for status in ("ACTIVE", "DRAINING", "REGISTERING", "DEREGISTERING", "REGISTRATION_FAILED"):
                instances.extend(_page(client, "list_container_instances", "containerInstanceArns",
                                       cluster=resource_id, status=status))
        except ClientError as exc:
            if (cluster is None or cluster.get("status") == "INACTIVE") and \
                    exc.response.get("Error", {}).get("Code") in (
                    "ClusterNotFoundException", "ClusterNotFound"):
                instances = []
            else:
                raise
        if instances:
            return False
        try:
            tasks = _list_tasks(client, resource_id)
        except ClientError as exc:
            if (cluster is None or cluster.get("status") == "INACTIVE") and \
                    exc.response.get("Error", {}).get("Code") in (
                    "ClusterNotFoundException", "ClusterNotFound"):
                tasks = []
            else:
                raise
        if not tasks:
            return True
        clear, _ = _task_eni_ids(session, client, resource_id, tasks, None)
        return clear


class ECSTaskDefinitionHandler:
    @staticmethod
    def client(session):
        return session.client("ecs", config=_RETRIES)

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if kinds:
            raise ValueError("An ECS task definition does not accept dependencies.")

    @staticmethod
    def validate_config(config: dict) -> dict:
        return _image_config(config)

    @staticmethod
    def verify_prerequisites(session, config: dict) -> None:
        image = _image_config(config, session.region_name)
        _validate_trust_and_permissions(session, image["execution_role_arn"], image)
        _validate_trust_and_permissions(session, image["task_role_arn"], None)
        _verify_image(session, image)

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("An ECS task definition requires explicit image and role configuration.")

    def create_configured(self, session, name: str, tags: dict[str, str],
                          dependencies: dict[str, Dependency], config: dict) -> CreatedResource:
        if dependencies or not isinstance(name, str) or \
                re.fullmatch(r"[A-Za-z0-9_-]+", name) is None:
            raise ValueError("An ECS task definition requires a name and no dependencies.")
        image = _image_config(config, session.region_name)
        response = self.client(session).register_task_definition(
            family=name,
            taskRoleArn=image["task_role_arn"],
            executionRoleArn=image["execution_role_arn"],
            networkMode="awsvpc",
            containerDefinitions=[{
                "name": "validation", "image": image["image_uri"], "essential": True,
            }],
            requiresCompatibilities=["FARGATE"],
            cpu="256",
            memory="512",
            tags=_tag_list(tags, name),
        )
        definition = response.get("taskDefinition")
        if not isinstance(definition, dict):
            raise ValueError("RegisterTaskDefinition returned no task definition; outcome is uncertain.")
        arn = definition.get("taskDefinitionArn")
        revision = definition.get("revision")
        if not isinstance(revision, int) or isinstance(revision, bool) or revision < 1 or \
                not isinstance(arn, str):
            if isinstance(arn, str) and arn:
                return CreatedResource(arn, "")
            raise ValueError("RegisterTaskDefinition returned malformed revision evidence.")
        expected_arn = f"arn:aws:ecs:{session.region_name}:{_ACCOUNT}:task-definition/{name}:{revision}"
        if arn != expected_arn or definition.get("family") != name:
            return CreatedResource(arn, "")
        identity = {
            "arn": arn, "family": name, "revision": revision, "image_uri": image["image_uri"],
            "execution_role_arn": image["execution_role_arn"],
            "task_role_arn": image["task_role_arn"],
        }
        if not self._matches_definition(definition, identity, True):
            return CreatedResource(arn, "")
        return CreatedResource(arn, _encoded(identity))

    def _definition(self, session, resource_id: str) -> dict:
        family, revision = _parse_arn(session, resource_id, "task-definition")
        response = self.client(session).describe_task_definition(taskDefinition=resource_id)
        definition = response.get("taskDefinition")
        if not isinstance(definition, dict) or definition.get("taskDefinitionArn") != resource_id or \
                definition.get("family") != family or definition.get("revision") != int(revision):
            raise ValueError("The exact tracked ECS task definition could not be verified.")
        return definition

    def _listed_status(self, session, resource_id: str) -> str | None:
        family, revision = _parse_arn(session, resource_id, "task-definition")
        for status in ("DELETE_IN_PROGRESS", "INACTIVE", "ACTIVE"):
            arns = _page(self.client(session), "list_task_definitions", "taskDefinitionArns",
                         familyPrefix=family, status=status)
            for arn in arns:
                if not isinstance(arn, str):
                    raise ValueError("ECS task-definition listing contains a malformed ARN.")
                listed_family, listed_revision = _parse_arn(session, arn, "task-definition")
                if listed_family == family and listed_revision == revision:
                    return status
        return None

    @staticmethod
    def _matches_definition(definition: dict, expected: dict, active_only: bool) -> bool:
        if definition.get("status") not in (("ACTIVE",) if active_only else
                                               ("INACTIVE", "DELETE_IN_PROGRESS")):
            return False
        containers = definition.get("containerDefinitions")
        return definition.get("networkMode") == "awsvpc" and \
            definition.get("requiresCompatibilities") == ["FARGATE"] and \
            definition.get("cpu") == "256" and definition.get("memory") == "512" and \
            definition.get("taskRoleArn") == expected.get("task_role_arn") and \
            definition.get("executionRoleArn") == expected.get("execution_role_arn") and \
            isinstance(containers, list) and len(containers) == 1 and \
            isinstance(containers[0], dict) and \
            containers[0].get("name") == "validation" and \
            containers[0].get("image") == expected.get("image_uri") and \
            containers[0].get("essential") is True and \
            all(not containers[0].get(key) for key in (
                "environment", "environmentFiles", "secrets", "logConfiguration", "mountPoints",
                "volumesFrom", "portMappings", "firelensConfiguration",
            )) and \
            definition.get("volumes", []) == []

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _read_identity(identity)
        if set(expected) != {"arn", "family", "revision", "image_uri",
                             "execution_role_arn", "task_role_arn"} or expected.get("arn") != resource_id:
            return False
        family, revision = _parse_arn(session, resource_id, "task-definition")
        if expected.get("family") != family or expected.get("revision") != int(revision):
            return False
        return self._matches_definition(self._definition(session, resource_id), expected, True)

    def matches_deletion_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _read_identity(identity)
        identity_fields = {"arn", "family", "revision", "image_uri",
                           "execution_role_arn", "task_role_arn"}
        if set(expected) != identity_fields or expected.get("arn") != resource_id:
            return False
        family, revision = _parse_arn(session, resource_id, "task-definition")
        if expected.get("family") != family or expected.get("revision") != int(revision):
            return False
        try:
            definition = self._definition(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ClientException":
                try:
                    _image_config({
                        "image": expected["image_uri"],
                        "execution_role_arn": expected["execution_role_arn"],
                        "task_role_arn": expected["task_role_arn"],
                    }, session.region_name)
                except (KeyError, ValueError):
                    return False
                return self._listed_status(session, resource_id) in ("INACTIVE", "DELETE_IN_PROGRESS")
            raise
        return self._matches_definition(definition, expected, False)

    def _deletion_tags_match(self, session, resource_id: str,
                             ownership_tags: dict[str, str] | None) -> bool:
        if ownership_tags is None:
            return True
        return _ownership_tags_match(session, resource_id, ownership_tags)

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        _parse_arn(session, resource_id, "task-definition")
        return _tag_resource(session, resource_id)

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        if self._definition(session, resource_id).get("status") != "ACTIVE":
            raise ValueError("Only an active ECS task definition may be tagged.")
        _mutate_tags(session, resource_id, changes)

    def exists(self, session, resource_id: str) -> bool:
        self._definition(session, resource_id)
        return True

    def deregister(self, session, resource_id: str) -> None:
        try:
            status = self._definition(session, resource_id).get("status")
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ClientException":
                raise
            status = self._listed_status(session, resource_id)
            if status is None:
                raise ValueError("The task-definition lifecycle status is not visible; refusing to guess.")
        if status in ("INACTIVE", "DELETE_IN_PROGRESS"):
            return
        if status != "ACTIVE":
            raise ValueError("The tracked ECS task definition has an unknown lifecycle status.")
        result = self.client(session).deregister_task_definition(taskDefinition=resource_id)
        changed = result.get("taskDefinition")
        if not isinstance(changed, dict) or changed.get("taskDefinitionArn") != resource_id or \
                changed.get("status") != "INACTIVE":
            raise ValueError("DeregisterTaskDefinition returned an unverified response.")

    def request_deletion(self, session, resource_id: str) -> None:
        try:
            status = self._definition(session, resource_id).get("status")
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ClientException":
                raise
            status = self._listed_status(session, resource_id)
            if status is None:
                raise ValueError("The task-definition lifecycle status is not visible; refusing to guess.")
        if status == "DELETE_IN_PROGRESS":
            return
        if status != "INACTIVE":
            raise ValueError("Deregister the exact task definition before permanent deletion.")
        response = self.client(session).delete_task_definitions(taskDefinitions=[resource_id])
        deleted = response.get("taskDefinitions")
        failures = response.get("failures")
        if not isinstance(deleted, list) or not isinstance(failures, list):
            raise ValueError("DeleteTaskDefinitions returned a malformed response.")
        if failures:
            if not deleted and len(failures) == 1 and isinstance(failures[0], dict) and \
                    failures[0].get("arn") == resource_id and isinstance(failures[0].get("reason"), str):
                reason = failures[0].get("reason", "unknown")
                raise ECSDeleteRejected(f"DeleteTaskDefinitions rejected deletion: {reason}.")
            raise ValueError("DeleteTaskDefinitions returned an unverified failure.")
        if len(deleted) != 1 or not isinstance(deleted[0], dict) or \
                deleted[0].get("taskDefinitionArn") != resource_id or \
                deleted[0].get("status") not in ("DELETE_IN_PROGRESS", "INACTIVE"):
            raise ValueError("DeleteTaskDefinitions returned no matching deletion acknowledgment.")

    def delete(self, session, resource_id: str) -> None:
        raise ValueError("Use the checkpointed deregister/request_deletion task-definition stages.")

    def deletion_observation(self, session, resource_id: str, identity: str | None = None,
                             ownership_tags: dict[str, str] | None = None) -> bool:
        family, revision = _parse_arn(session, resource_id, "task-definition")
        client = self.client(session)
        for status in ("ACTIVE", "INACTIVE", "DELETE_IN_PROGRESS"):
            arns = _page(client, "list_task_definitions", "taskDefinitionArns",
                         familyPrefix=family, status=status)
            for arn in arns:
                if not isinstance(arn, str):
                    raise ValueError("ECS task-definition listing contains a malformed ARN.")
                _parse_arn(session, arn, "task-definition")
                listed_family, listed_revision = _parse_arn(session, arn, "task-definition")
                if listed_family == family and listed_revision == revision:
                    if not self._deletion_tags_match(session, resource_id, ownership_tags):
                        return False
                    if identity is not None and not self.matches_deletion_identity(
                            session, resource_id, identity):
                        return False
                    return False
        return True


class ECSServiceHandler:
    @staticmethod
    def client(session):
        return session.client("ecs", config=_RETRIES)

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if Counter(kinds) != Counter(["vpc", "subnet", "subnet", "security-group",
                                     "ecs-cluster", "ecs-task-definition"]):
            raise ValueError("An ECS service requires its tracked private network, cluster, and task definition.")

    @staticmethod
    def validate_config(config: dict) -> dict:
        allowed = {"desired_count", "image", "execution_role_arn", "task_role_arn",
                   "accept_best_effort", "accept_best_effort_cleanup"}
        if not isinstance(config, dict) or set(config) - allowed:
            raise ValueError("ECS service config contains unsupported fields.")
        if config.get("desired_count", 0) != 0:
            raise ValueError("Positive ECS desired counts are not supported.")
        if "desired_count" in config and type(config["desired_count"]) is not int:
            raise ValueError("ECS desired_count must be the integer zero.")
        task_keys = {"image", "execution_role_arn", "task_role_arn"}
        if task_keys.intersection(config) and not task_keys.issubset(config):
            raise ValueError("ECS service config requires the image and both task role ARNs.")
        for key in ("accept_best_effort", "accept_best_effort_cleanup"):
            if key in config and config[key] is not True:
                raise ValueError("ECS identity and cleanup risk approvals must be explicitly true.")
        risk_keys = {"accept_best_effort", "accept_best_effort_cleanup"}
        if risk_keys.intersection(config) and not risk_keys.issubset(config):
            raise ValueError("Both ECS identity and cleanup risk approvals are required.")
        return {"desired_count": 0}

    @staticmethod
    def verify_prerequisites(session, config: dict | None = None) -> None:
        if config is not None:
            ECSServiceHandler.validate_config(config)
        ECSClusterHandler.verify_prerequisites(session)

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("An ECS service requires explicit cluster, network, and task-definition dependencies.")

    def create_configured(self, session, name: str, tags: dict[str, str],
                          dependencies: dict[str, Dependency], config: dict) -> CreatedResource:
        self.validate_config(config)
        if not isinstance(name, str) or re.fullmatch(r"[A-Za-z0-9_-]+", name) is None or len(name) > 36:
            raise ValueError("ECS service name must be valid and at most 36 characters for clientToken=name.")
        values = _dependencies(dependencies, ["vpc", "subnet", "subnet", "security-group",
                                              "ecs-cluster", "ecs-task-definition"])
        cluster_arn = values["ecs-cluster"][0]
        cluster_name = _parse_arn(session, cluster_arn, "cluster")[0]
        task_definition = values["ecs-task-definition"][0]
        _parse_arn(session, task_definition, "task-definition")
        subnets = values["subnet"]
        vpc_id = values["vpc"][0]
        security_group = values["security-group"][0]
        if re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id) is None or \
                len(set(subnets)) != 2 or any(
                    re.fullmatch(r"subnet-[0-9a-f]{8,17}", item) is None for item in subnets
                ) or re.fullmatch(r"sg-[0-9a-f]{8,17}", security_group) is None:
            raise ValueError("ECS Fargate requires two distinct tracked subnets and one security group.")
        network = {"awsvpcConfiguration": {
            "subnets": sorted(subnets),
            "securityGroups": [security_group],
            "assignPublicIp": "DISABLED",
        }}
        response = self.client(session).create_service(
            cluster=cluster_arn,
            serviceName=name,
            taskDefinition=task_definition,
            desiredCount=0,
            clientToken=name,
            launchType="FARGATE",
            platformVersion="LATEST",
            schedulingStrategy="REPLICA",
            networkConfiguration=network,
            enableECSManagedTags=True,
            propagateTags="TASK_DEFINITION",
            tags=_tag_list(tags, name),
        )
        service = response.get("service")
        if not isinstance(service, dict):
            raise ValueError("CreateService returned no service; outcome remains uncertain.")
        arn = service.get("serviceArn")
        created_at = service.get("createdAt")
        request_id = response.get("ResponseMetadata", {}).get("RequestId")
        expected_arn = f"arn:aws:ecs:{session.region_name}:{_ACCOUNT}:service/{cluster_name}/{name}"
        if arn != expected_arn or service.get("clusterArn") != cluster_arn or \
                service.get("taskDefinition") != task_definition or not _aware_datetime(created_at) or \
                not isinstance(request_id, str) or not request_id or service.get("desiredCount") != 0:
            if isinstance(arn, str) and arn:
                return CreatedResource(arn, "")
            raise ValueError("CreateService returned no resource ID; outcome remains uncertain.")
        platform = service.get("platformVersion")
        if not isinstance(platform, str) or not re.fullmatch(r"(?:LATEST|[0-9]+\.[0-9]+\.[0-9]+)", platform):
            return CreatedResource(arn, "")
        identity = {
            "arn": arn, "cluster": cluster_arn, "task_definition": task_definition,
            "service_name": name, "created_at": created_at.isoformat(),
            "request_id": request_id, "network": network["awsvpcConfiguration"],
            "platform_version": platform,
        }
        if not self._matches_service_config(service, identity, deletion=False):
            return CreatedResource(arn, "")
        return CreatedResource(arn, _encoded(identity))

    @staticmethod
    def _matches_service_config(service: dict, expected: dict, deletion: bool) -> bool:
        statuses = ("DRAINING", "INACTIVE") if deletion else ("ACTIVE",)
        try:
            created_at = service.get("createdAt")
            created = created_at.isoformat() if _aware_datetime(created_at) else None
            expected_created = expected.get("created_at")
            if isinstance(expected_created, str):
                expected_created = datetime.fromisoformat(expected_created).isoformat()
        except (ValueError, TypeError):
            return False
        network = service.get("networkConfiguration")
        vpc = network.get("awsvpcConfiguration") if isinstance(network, dict) else None
        expected_network = expected.get("network")
        deployment_controller = service.get("deploymentController", {"type": "ECS"})
        deployment_configuration = service.get("deploymentConfiguration", {})
        service_connect = service.get("serviceConnectConfiguration")
        if not isinstance(expected_network, dict) or not isinstance(deployment_controller, dict) or \
                not isinstance(deployment_configuration, dict) or \
                (service_connect is not None and not isinstance(service_connect, dict)):
            return False
        return service.get("serviceArn") == expected.get("arn") and \
            service.get("clusterArn") == expected.get("cluster") and \
            service.get("taskDefinition") == expected.get("task_definition") and \
            service.get("status") in statuses and service.get("desiredCount") == 0 and \
            service.get("runningCount") == 0 and service.get("pendingCount") == 0 and \
            service.get("schedulingStrategy") == "REPLICA" and service.get("launchType") == "FARGATE" and \
            service.get("platformVersion") == expected.get("platform_version", "LATEST") and isinstance(vpc, dict) and \
            isinstance(vpc.get("subnets"), list) and isinstance(vpc.get("securityGroups"), list) and \
            vpc.get("assignPublicIp") == "DISABLED" and \
            sorted(vpc.get("subnets", [])) == sorted(expected_network.get("subnets", [])) and \
            vpc.get("securityGroups") == expected_network.get("securityGroups") and \
            service.get("loadBalancers", []) == [] and service.get("serviceRegistries", []) == [] and \
            service.get("capacityProviderStrategy", []) == [] and created == expected_created and \
            deployment_controller.get("type", "ECS") == "ECS" and \
            deployment_configuration.get("strategy", "ROLLING") == "ROLLING" and \
            service.get("enableECSManagedTags", True) is True and \
            service.get("propagateTags", "TASK_DEFINITION") == "TASK_DEFINITION" and \
            service.get("enableExecuteCommand", False) is False and \
            not service_connect and \
            service.get("placementConstraints", []) == [] and \
            service.get("placementStrategy", []) == []

    @staticmethod
    def _valid_identity(session, resource_id: str, expected: dict) -> bool:
        required = {"arn", "cluster", "task_definition", "service_name", "created_at",
                    "request_id", "network"}
        if set(expected) not in (required, required | {"platform_version"}) or expected.get("arn") != resource_id or \
                not isinstance(expected.get("request_id"), str) or not expected["request_id"]:
            return False
        cluster_name, service_name = _parse_arn(session, resource_id, "service")
        cluster_arn = f"arn:aws:ecs:{session.region_name}:{_ACCOUNT}:cluster/{cluster_name}"
        try:
            _parse_arn(session, expected["task_definition"], "task-definition")
            created = datetime.fromisoformat(expected["created_at"])
        except (KeyError, TypeError, ValueError):
            return False
        network = expected.get("network")
        return expected.get("cluster") == cluster_arn and expected.get("service_name") == service_name and \
            _aware_datetime(created) and isinstance(network, dict) and \
            set(network) == {"subnets", "securityGroups", "assignPublicIp"} and \
            isinstance(network.get("subnets"), list) and len(network["subnets"]) == 2 and \
            len(set(network["subnets"])) == 2 and \
            all(isinstance(item, str) and
                re.fullmatch(r"subnet-[0-9a-f]{8,17}", item) is not None
                for item in network["subnets"]) and \
            isinstance(network.get("securityGroups"), list) and len(network["securityGroups"]) == 1 and \
            isinstance(network["securityGroups"][0], str) and \
            re.fullmatch(r"sg-[0-9a-f]{8,17}", network["securityGroups"][0]) is not None and \
            network.get("assignPublicIp") == "DISABLED"

    def _service(self, session, resource_id: str) -> dict | None:
        cluster_name, _ = _parse_arn(session, resource_id, "service")
        cluster_arn = f"arn:aws:ecs:{session.region_name}:{_ACCOUNT}:cluster/{cluster_name}"
        response = self.client(session).describe_services(cluster=cluster_arn, services=[resource_id])
        services = response.get("services")
        if not isinstance(services, list):
            raise ValueError("ECS service description is malformed.")
        missing = _not_found_failure(response, resource_id)
        if not services:
            if missing:
                return None
            raise ValueError("ECS did not return the exact service or a documented MISSING failure.")
        if missing or len(services) != 1 or not isinstance(services[0], dict) or \
                services[0].get("serviceArn") != resource_id or services[0].get("clusterArn") != cluster_arn:
            raise ValueError("ECS returned an inexact service description.")
        return services[0]

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _read_identity(identity)
        if not self._valid_identity(session, resource_id, expected):
            return False
        service = self._service(session, resource_id)
        return service is not None and self._matches_service_config(service, expected, False)

    def matches_deletion_identity(self, session, resource_id: str, identity: str) -> bool:
        expected = _read_identity(identity)
        if not self._valid_identity(session, resource_id, expected):
            return False
        service = self._service(session, resource_id)
        return service is not None and self._matches_service_config(service, expected, True)

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        if self._service(session, resource_id) is None:
            raise ValueError("The tracked ECS service is absent.")
        return _tag_resource(session, resource_id)

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        service = self._service(session, resource_id)
        if service is None or service.get("status") != "ACTIVE":
            raise ValueError("Only an active ECS service may be tagged.")
        _mutate_tags(session, resource_id, changes)

    def exists(self, session, resource_id: str) -> bool:
        return self._service(session, resource_id) is not None

    def service_cleanup_ready(self, session, resource_id: str, identity: str) -> bool:
        expected = _read_identity(identity)
        if not self._valid_identity(session, resource_id, expected):
            return False
        service = self._service(session, resource_id)
        if service is None or service.get("status") != "ACTIVE" or \
                not self._matches_service_config(service, expected, False) or \
                service.get("runningCount") != 0 or service.get("pendingCount") != 0:
            return False
        tasks = _list_tasks(self.client(session), expected["cluster"], expected["service_name"])
        if not tasks:
            return True
        clear, _ = _task_eni_ids(session, self.client(session), expected["cluster"],
                                 tasks, expected["service_name"])
        return clear

    def delete(self, session, resource_id: str) -> None:
        service = self._service(session, resource_id)
        if service is None or service.get("status") != "ACTIVE" or \
                service.get("desiredCount") != 0 or service.get("runningCount") != 0 or \
                service.get("pendingCount") != 0:
            raise ValueError("Refusing to delete a service with missing identity or task capacity.")
        cluster_name, service_name = _parse_arn(session, resource_id, "service")
        cluster_arn = f"arn:aws:ecs:{session.region_name}:{_ACCOUNT}:cluster/{cluster_name}"
        tasks = _list_tasks(self.client(session), cluster_arn, service_name)
        if tasks:
            clear, _ = _task_eni_ids(session, self.client(session), cluster_arn, tasks, service_name)
            if not clear:
                raise ValueError("Refusing to delete a service with running tasks or task ENIs.")
        result = self.client(session).delete_service(cluster=cluster_arn, service=resource_id, force=False)
        deleted = result.get("service")
        if not isinstance(deleted, dict) or deleted.get("serviceArn") != resource_id or \
                deleted.get("clusterArn") != cluster_arn or \
                deleted.get("status") not in ("DRAINING", "INACTIVE"):
            raise ValueError("DeleteService returned an unverified response.")

    def deletion_observation(self, session, resource_id: str, identity: str,
                             ownership_tags: dict[str, str] | None = None,
                             checkpoint=None, observed_dependencies: dict | None = None) -> bool:
        expected = _read_identity(identity)
        if not self._valid_identity(session, resource_id, expected):
            return False
        service = self._service(session, resource_id)
        tasks = _list_tasks(self.client(session), expected["cluster"], expected["service_name"])

        def persist(observed: dict) -> None:
            if checkpoint is None:
                return
            checkpoint({
                "tasks": [
                    {"task_arn": task_arn, "network_interface_ids": eni_ids,
                     "service_name": expected["service_name"]}
                    for task_arn, eni_ids in sorted(observed.items())
                ],
                "network_interfaces": sorted({
                    eni_id for eni_ids in observed.values() for eni_id in eni_ids
                }),
            })
        clear, observed = _task_eni_ids(session, self.client(session), expected["cluster"],
                                        tasks, expected["service_name"], observed_dependencies, persist)
        if service is None:
            return clear
        if not _ownership_tags_match(session, resource_id, ownership_tags):
            return False
        exact_generation = self._matches_service_config(service, expected, True)
        return exact_generation and service.get("status") == "INACTIVE" and clear
