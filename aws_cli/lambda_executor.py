"""Checkpointed lifecycle for one explicitly approved Lambda function."""

import getpass
import json
import uuid
from datetime import datetime

from . import executor, manifests
from .handlers.lambda_function import hello_world_package, package_bytes, validate_config, verify_role
from .models import CreateSpec, CreatedResource


ROLE_KIND = "lambda-execution-role"


def _initial_role_tags_match(session, handler, role, expected):
    actual = handler.read_tags(session, role["id"])
    if any(key not in actual or actual[key] != value for key, value in expected.items()):
        return False
    extra = actual.keys() - expected.keys()
    if extra:
        print(f"IAM role has additional tags: {', '.join(sorted(extra))}")
    return True


def _wait_active(session, root, manifest, handler, item):
    deadline = executor.monotonic() + 120
    identity = json.loads(item["creation_identity"])
    while True:
        configuration = handler.configuration(session, item["id"])
        if not handler.matches_configuration(item["id"], identity, configuration, allow_pending_revision=True):
            raise ValueError("Lambda creation identity could not be verified.")
        state = configuration.get("State")
        if state == "Active":
            if identity["RevisionId"] != configuration["RevisionId"]:
                identity["create_revision_id"] = identity["RevisionId"]
                identity["RevisionId"] = configuration["RevisionId"]
                item["creation_identity"] = json.dumps(identity, sort_keys=True)
                manifests.save(root, manifest)
                print("Lambda revision changed during provisioning; Active revision checkpointed. "
                      "Modification or replacement cannot be ruled out.")
            return
        if state != "Pending":
            raise ValueError("Lambda provisioning state is failed or unverified.")
        remaining = deadline - executor.monotonic()
        if remaining <= 0:
            raise ValueError("Lambda provisioning remains unverified; investigate the tracked run.")
        executor.sleep(min(5, remaining))


def _check_initial_function_tags(session, handler, item, expected):
    actual = handler.read_tags(session, item["id"])
    if actual.keys() & expected.keys():
        raise ValueError("New Lambda function already has requested tags; refusing adoption.")
    if actual:
        print(f"Lambda function has additional tags: {', '.join(sorted(actual))}")


def _initial_function_tags_match(session, handler, item):
    actual = handler.read_tags(session, item["id"])
    return all(key in actual and actual[key] == value for key, value in item["pending_tags"].items())


def _reconcile_initial_tag_revision(session, root, manifest, item, handler):
    _evidence(session, manifest, item)
    if item.get("status") != "INIT_TAG_PENDING" or item.get("initial_tag_acknowledged") is not True:
        raise ValueError("Initial Lambda tag acknowledgement is missing.")
    expected_tags = item.get("pending_tags")
    if not isinstance(expected_tags, dict) or any(
            expected_tags.get(key) != value for key, value in item["ownership_tags"].items()):
        raise ValueError("Initial Lambda tag evidence is invalid.")
    if not _initial_function_tags_match(session, handler, item):
        return False
    identity = json.loads(item["creation_identity"])
    configuration = handler.configuration(session, item["id"])
    if configuration.get("State") != "Active" or not handler.matches_configuration(
            item["id"], identity, configuration, allow_revision_change=True):
        raise ValueError("Lambda identity could not be verified after initial tagging.")
    if identity["RevisionId"] != configuration["RevisionId"]:
        identity["pre_initial_tag_revision_id"] = identity["RevisionId"]
        identity["RevisionId"] = configuration["RevisionId"]
        item["creation_identity"] = json.dumps(identity, sort_keys=True)
        manifests.save(root, manifest)
        print("Lambda revision changed after initial tagging; new revision checkpointed. "
              "Modification or replacement cannot be ruled out.")
    return True


def _initial_tags_observed(session, root, manifest, item):
    _evidence(session, manifest, item)
    handler = executor.handler_for("lambda")
    if item.get("initial_tag_acknowledged") is True:
        return _reconcile_initial_tag_revision(session, root, manifest, item, handler)
    if not handler.matches_identity(session, item["id"], item["creation_identity"]):
        raise ValueError("Tracked Lambda identity has changed.")
    return _initial_function_tags_match(session, handler, item)


def _reconcile_tag_revision(session, root, manifest, item, handler):
    _evidence(session, manifest, item)
    if item.get("status") != "TAG_PENDING" or item.get("tag_acknowledged") is not True:
        raise ValueError("Lambda tag acknowledgement is missing.")
    changes = item.get("pending_tags")
    if not isinstance(changes, dict) or not changes:
        raise ValueError("Lambda pending tag evidence is invalid.")
    actual = handler.read_tags(session, item["id"])
    if any(actual.get(key) != value for key, value in item["ownership_tags"].items()) or any(
            (key in actual if value is None else actual.get(key) != value)
            for key, value in changes.items()):
        raise ValueError("Lambda tag readback did not match; outcome remains pending.")
    identity = json.loads(item["creation_identity"])
    configuration = handler.configuration(session, item["id"])
    if configuration.get("State") != "Active" or not handler.matches_configuration(
            item["id"], identity, configuration, allow_revision_change=True):
        raise ValueError("Lambda identity could not be verified after tagging.")
    if identity["RevisionId"] != configuration["RevisionId"]:
        identity["pre_tag_revision_id"] = identity["RevisionId"]
        identity["RevisionId"] = configuration["RevisionId"]
        item["creation_identity"] = json.dumps(identity, sort_keys=True)
        manifests.save(root, manifest)
        print("Lambda revision changed after tagging; new revision checkpointed. "
              "Modification or replacement cannot be ruled out.")


def managed_plan():
    role = CreateSpec(str(uuid.uuid4()), ROLE_KIND)
    function = CreateSpec(str(uuid.uuid4()), "lambda", (role.key,))
    return [role, function]


def _managed_graph(manifest):
    resources = manifest.get("resources")
    if not isinstance(resources, list) or len(resources) != 2:
        raise ValueError("Managed Lambda bundle must contain exactly a function and role.")
    roles = [item for item in resources if item.get("type") == ROLE_KIND]
    parents = [item for item in resources if item.get("type") == "lambda"]
    if len(roles) != 1 or len(parents) != 1:
        raise ValueError("Managed Lambda bundle graph is invalid.")
    role, parent = roles[0], parents[0]
    if not role.get("key") or not parent.get("key") or role["key"] == parent["key"] or \
            role.get("dependencies") != [] or role.get("managed_parent") != parent["key"] or \
            parent.get("dependencies") != [role["key"]] or parent.get("managed_parent") is not None or \
            role.get("ownership_tags") != parent.get("ownership_tags"):
        raise ValueError("Managed Lambda dependency graph is invalid.")
    config = parent.get("bundle_config")
    if not isinstance(config, dict) or config.get("managed_role") is not True or any(
            config.get(key) is not True for key in
            ("accept_identity_risks", "accept_cleanup_risks", "accept_role_risks")):
        raise ValueError("Managed Lambda risk approvals are missing.")
    if parent.get("created") is True:
        try:
            identity = json.loads(parent.get("creation_identity", ""))
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("Managed Lambda creation identity is malformed.") from exc
        if not isinstance(identity, dict) or identity.get("Role") != role.get("id") or not role.get("id"):
            raise ValueError("Lambda creation identity does not match the recorded role.")
    return parent, role


def create_managed(session, root, kinds, user_tags, dry_run, plan, config):
    if not isinstance(config, dict) or config != {
            "managed_role": True, "accept_identity_risks": True,
            "accept_cleanup_risks": True, "accept_role_risks": True} or \
            kinds != [ROLE_KIND, "lambda"] or not isinstance(plan, list) or len(plan) != 2 or \
            any(not isinstance(item, CreateSpec) for item in plan) or \
            plan[0].kind != ROLE_KIND or plan[0].dependencies or \
            plan[1].kind != "lambda" or plan[1].dependencies != (plan[0].key,):
        raise ValueError("Managed Lambda requires a dedicated role and explicit risk approvals.")
    if user_tags:
        from .tags import parse_changes
        parse_changes([f"{k}={v}" for k, v in user_tags.items()], [])
    caller = executor.guard(session)
    print(f"Account: {caller['Account']}\nARN: {caller['Arn']}\nRegion: {session.region_name}")
    if dry_run:
        return None
    run_id = str(uuid.uuid4())
    owner = {"team": "omnitrix", "managed-by": "aws-resource-tool",
             "created-by": getpass.getuser(), "run-id": run_id}
    role = {"key": plan[0].key, "id": None, "name": f"aws-resource-lambda-{uuid.uuid4()}",
            "type": ROLE_KIND, "status": "PLANNED", "created": False, "dependencies": [],
            "managed_parent": plan[1].key, "ownership_tags": owner.copy(),
            "initial_tags": {**user_tags, **owner}, "created_at": executor.now()}
    parent = {"key": plan[1].key, "id": None, "name": f"aws-resource-{uuid.uuid4()}",
              "type": "lambda", "status": "PLANNED", "created": False,
              "dependencies": [role["key"]], "ownership_tags": owner.copy(),
              "created_at": executor.now(), "bundle_config": config.copy()}
    manifest = {"run_id": run_id, "account": caller["Account"], "region": session.region_name,
                "caller_arn": caller["Arn"], "created_at": executor.now(), "resources": [role, parent]}
    _managed_graph(manifest)
    manifests.save(root, manifest)
    print(f"Run ID: {run_id}")
    role_handler = executor.handler_for(ROLE_KIND)
    executor.guard(session)
    role["status"] = "CREATING"
    manifests.save(root, manifest)
    receipt = role_handler.create(session, role["name"], {**user_tags, **owner}, {})
    if not isinstance(receipt, CreatedResource) or not receipt.resource_id:
        raise ValueError("IAM role create returned no ARN; outcome is uncertain.")
    role.update(id=receipt.resource_id, status="UNVERIFIED",
                created=isinstance(receipt.identity, str) and bool(receipt.identity))
    if role["created"]:
        role["creation_identity"] = receipt.identity
    manifests.save(root, manifest)
    if not role["created"]:
        raise ValueError("IAM role ARN was recorded without generation evidence; investigate manually.")
    executor.verify(session, manifest, role, statuses=("UNVERIFIED",))
    if not _initial_role_tags_match(session, role_handler, role, role["initial_tags"]):
        raise ValueError("IAM role creation tags did not match; outcome remains unverified.")
    role["status"] = "ACTIVE"
    del role["initial_tags"]
    manifests.save(root, manifest)

    parent_config = {"runtime": "python3.12", "handler": "app.handler", "role_arn": role["id"]}
    executor.verify(session, manifest, role)
    executor.guard(session)
    parent["status"] = "CREATING"
    manifests.save(root, manifest)
    handler = executor.handler_for("lambda")
    receipt = handler.create_configured(session, parent["name"], parent_config, hello_world_package())
    if not isinstance(receipt, CreatedResource) or not receipt.resource_id:
        raise ValueError("Lambda create returned no ARN; outcome is uncertain.")
    parent.update(id=receipt.resource_id, status="UNVERIFIED",
                  created=isinstance(receipt.identity, str) and bool(receipt.identity))
    if parent["created"]:
        parent["creation_identity"] = receipt.identity
    manifests.save(root, manifest)
    if not parent["created"]:
        raise ValueError("Lambda ARN was recorded without complete creation evidence; investigate manually.")
    _wait_active(session, root, manifest, handler, parent)
    _check_initial_function_tags(session, handler, parent, {**user_tags, **owner})
    parent.update(status="INIT_TAG_PENDING", pending_tags={**user_tags, **owner})
    manifests.save(root, manifest)
    executor.verify(session, manifest, role)
    if not handler.matches_identity(session, parent["id"], parent["creation_identity"]):
        raise ValueError("Tracked Lambda identity has changed before initial tagging.")
    executor.guard(session)
    handler.update_tags(session, parent["id"], parent["pending_tags"])
    parent["initial_tag_acknowledged"] = True
    manifests.save(root, manifest)
    if not _reconcile_initial_tag_revision(session, root, manifest, parent, handler):
        raise ValueError("Lambda initial tag readback did not match; outcome remains pending.")
    executor.verify(session, manifest, parent, statuses=("INIT_TAG_PENDING",))
    parent["status"] = "ACTIVE"
    del parent["pending_tags"]
    manifests.save(root, manifest)
    return run_id


def create(session, root, kinds, user_tags, dry_run, plan, config):
    if isinstance(config, dict) and config.get("managed_role") is True:
        return create_managed(session, root, kinds, user_tags, dry_run, plan, config)
    validate_config(config)
    if kinds != ["lambda"] or not isinstance(plan, list) or len(plan) != 1 or \
            not isinstance(plan[0], CreateSpec) or plan[0].kind != "lambda" or plan[0].dependencies:
        raise ValueError("Select exactly one Lambda function without dependencies.")
    if user_tags:
        from .tags import parse_changes
        parse_changes([f"{k}={v}" for k, v in user_tags.items()], [])
    code = package_bytes(config["package_path"])
    caller = executor.guard(session)
    print(f"Account: {caller['Account']}\nARN: {caller['Arn']}\nRegion: {session.region_name}")
    if dry_run:
        return None
    verify_role(session, config["role_arn"])
    run_id = str(uuid.uuid4())
    owner = {"team": "omnitrix", "managed-by": "aws-resource-tool",
             "created-by": getpass.getuser(), "run-id": run_id}
    item = {
        "key": plan[0].key, "id": None, "name": f"aws-resource-{uuid.uuid4()}",
        "type": "lambda", "status": "PLANNED", "created": False, "dependencies": [],
        "ownership_tags": owner, "created_at": executor.now(),
        "bundle_config": {"accept_identity_risks": True, "accept_cleanup_risks": True},
    }
    manifest = {"run_id": run_id, "account": caller["Account"], "region": session.region_name,
                "caller_arn": caller["Arn"], "created_at": executor.now(), "resources": [item]}
    manifests.save(root, manifest)
    print(f"Run ID: {run_id}")
    executor.guard(session)
    verify_role(session, config["role_arn"])
    item["status"] = "CREATING"
    manifests.save(root, manifest)
    handler = executor.handler_for("lambda")
    receipt = handler.create_configured(session, item["name"], config, code)
    if not isinstance(receipt, CreatedResource) or not receipt.resource_id:
        raise ValueError("Lambda create returned no ARN; outcome is uncertain.")
    item.update(id=receipt.resource_id, status="UNVERIFIED",
                created=isinstance(receipt.identity, str) and bool(receipt.identity))
    if item["created"]:
        item["creation_identity"] = receipt.identity
    manifests.save(root, manifest)
    if not item["created"]:
        raise ValueError("Lambda ARN was recorded without complete creation evidence; investigate manually.")
    _wait_active(session, root, manifest, handler, item)
    _check_initial_function_tags(session, handler, item, {**user_tags, **owner})
    item.update(status="INIT_TAG_PENDING", pending_tags={**user_tags, **owner})
    manifests.save(root, manifest)
    if not handler.matches_identity(session, item["id"], item["creation_identity"]):
        raise ValueError("Tracked Lambda identity has changed before initial tagging.")
    executor.guard(session)
    handler.update_tags(session, item["id"], item["pending_tags"])
    item["initial_tag_acknowledged"] = True
    manifests.save(root, manifest)
    if not _reconcile_initial_tag_revision(session, root, manifest, item, handler):
        raise ValueError("Lambda initial tag readback did not match; outcome remains pending.")
    executor.verify(session, manifest, item, statuses=("INIT_TAG_PENDING",))
    item["status"] = "ACTIVE"
    del item["pending_tags"]
    manifests.save(root, manifest)
    return run_id


def _evidence(session, manifest, item):
    if manifest.get("account") != executor.guard(session).get("Account") or \
            manifest.get("region") != session.region_name:
        raise ValueError("Manifest account or region does not match the caller.")
    owner = item.get("ownership_tags")
    config = item.get("bundle_config")
    managed = isinstance(config, dict) and config.get("managed_role") is True
    if managed:
        parent, _ = _managed_graph(manifest)
        if parent.get("key") != item.get("key"):
            raise ValueError("Managed Lambda parent is invalid.")
    if item.get("type") != "lambda" or (not managed and item.get("dependencies") != []) or \
            item.get("managed_parent") is not None or item.get("created") is not True or \
            not item.get("id") or not item.get("creation_identity") or \
            not isinstance(config, dict) or config.get("accept_identity_risks") is not True or \
            config.get("accept_cleanup_risks") is not True or not isinstance(owner, dict) or \
            owner.get("run-id") != manifest["run_id"] or owner.get("team") != "omnitrix" or \
            owner.get("managed-by") != "aws-resource-tool" or not owner.get("created-by") or \
            item.get("base") is not None or "aws-resource-base" in owner:
        raise ValueError("Lambda ownership or risk evidence is incomplete.")


def observe_deletion(session, root, manifest, item):
    _evidence(session, manifest, item)
    if item.get("delete_verified") is not True or item.get("delete_acknowledged") is not True:
        raise ValueError("Lambda delete outcome is unknown; manual investigation required.")
    handler = executor.handler_for("lambda")
    if handler.exists(session, item["id"]):
        executor.verify(session, manifest, item, statuses=("DELETE_PENDING",))
        for key in ("absence_first_at", "absence_last_at", "absence_observations"):
            item.pop(key, None)
        manifests.save(root, manifest)
        return False
    stamp = datetime.fromisoformat(executor.now())
    first, last, count = item.get("absence_first_at"), item.get("absence_last_at"), item.get("absence_observations", 0)
    if first is None and last is None and count == 0:
        first = last = stamp
        count = 1
    else:
        if not isinstance(first, str) or not isinstance(last, str) or type(count) is not int or count < 1:
            raise ValueError("Invalid Lambda deletion observation checkpoint.")
        first, last = datetime.fromisoformat(first), datetime.fromisoformat(last)
        if first.utcoffset() is None or last.utcoffset() is None or stamp.utcoffset() is None or \
                stamp < last or last < first:
            raise ValueError("Invalid Lambda deletion observation timestamps.")
        if (stamp - last).total_seconds() >= 60:
            last, count = stamp, count + 1
    item.update(absence_first_at=first.isoformat(), absence_last_at=last.isoformat(),
                absence_observations=count)
    if executor.asg_absence_observed(item):
        item.update(status="DELETION_ASSUMED", deletion_observed_at=executor.now())
    manifests.save(root, manifest)
    return item["status"] == "DELETION_ASSUMED"


def _role_evidence(session, manifest, role):
    parent, expected = _managed_graph(manifest)
    if expected.get("key") != role.get("key") or \
            manifest.get("account") != executor.guard(session).get("Account") or \
            manifest.get("region") != session.region_name or role.get("created") is not True or \
            not role.get("id") or not role.get("creation_identity") or role.get("base") is not None:
        raise ValueError("Managed Lambda role ownership evidence is incomplete.")
    owner = role.get("ownership_tags")
    if not isinstance(owner, dict) or owner.get("run-id") != manifest["run_id"] or \
            owner.get("team") != "omnitrix" or owner.get("managed-by") != "aws-resource-tool" or \
            not owner.get("created-by") or "aws-resource-base" in owner:
        raise ValueError("Managed Lambda role ownership evidence is incomplete.")
    return parent


def _observe_role(session, root, manifest, role):
    _role_evidence(session, manifest, role)
    if role.get("delete_verified") is not True or role.get("delete_acknowledged") is not True:
        raise ValueError("IAM role deletion outcome is unknown; manual investigation required.")
    handler = executor.handler_for(ROLE_KIND)
    if handler.exists(session, role["id"]):
        executor.verify(session, manifest, role, statuses=("DELETE_PENDING",))
        for key in ("absence_first_at", "absence_last_at", "absence_observations"):
            role.pop(key, None)
        manifests.save(root, manifest)
        return False
    stamp = datetime.fromisoformat(executor.now())
    first, last = role.get("absence_first_at"), role.get("absence_last_at")
    count = role.get("absence_observations", 0)
    if first is None and last is None and count == 0:
        first = last = stamp
        count = 1
    else:
        if not isinstance(first, str) or not isinstance(last, str) or type(count) is not int or count < 1:
            raise ValueError("Invalid IAM role deletion observation checkpoint.")
        first, last = datetime.fromisoformat(first), datetime.fromisoformat(last)
        if first.utcoffset() is None or last.utcoffset() is None or stamp.utcoffset() is None or \
                stamp < last or last < first:
            raise ValueError("Invalid IAM role deletion observation timestamps.")
        if (stamp - last).total_seconds() >= 60:
            last, count = stamp, count + 1
    role.update(absence_first_at=first.isoformat(), absence_last_at=last.isoformat(),
                absence_observations=count)
    if executor.asg_absence_observed(role):
        role.update(status="DELETION_ASSUMED", deletion_observed_at=executor.now())
    manifests.save(root, manifest)
    return role["status"] == "DELETION_ASSUMED"


def _wait_observation(observe):
    deadline = executor.monotonic() + 300
    while not observe():
        remaining = deadline - executor.monotonic()
        if remaining <= 0:
            raise ValueError("Lambda bundle cleanup remains pending; use status --recover.")
        executor.sleep(min(60, remaining))


def change_managed(session, root, manifest, resources, operation, changes, dry_run):
    parent, role = _managed_graph(manifest)
    requested = [item.get("key") for item in resources]
    if len(set(requested)) != len(requested) or set(requested) != {parent["key"], role["key"]}:
        raise ValueError("Select the complete tracked Lambda bundle.")
    _role_evidence(session, manifest, role)
    if operation == "tag":
        if parent["status"] != "ACTIVE" or role["status"] != "ACTIVE":
            raise ValueError("Lambda bundle is not fully active.")
        executor.verify(session, manifest, parent)
        executor.verify(session, manifest, role)
        if dry_run:
            return
        for item in (parent, role):
            handler = executor.verify(session, manifest, item)
            item.update(status="TAG_PENDING", pending_tags=changes)
            manifests.save(root, manifest)
            executor.guard(session)
            handler.update_tags(session, item["id"], changes)
            if item is parent:
                item["tag_acknowledged"] = True
                manifests.save(root, manifest)
                _reconcile_tag_revision(session, root, manifest, item, handler)
            actual = handler.read_tags(session, item["id"])
            if any((key in actual if value is None else actual.get(key) != value)
                   for key, value in changes.items()):
                raise ValueError("Lambda bundle tag readback did not match; outcome remains pending.")
            executor.verify(session, manifest, item, statuses=("TAG_PENDING",))
            item["status"] = "ACTIVE"
            del item["pending_tags"]
            item.pop("tag_acknowledged", None)
            manifests.save(root, manifest)
        return
    if operation != "delete":
        raise ValueError("Invalid Lambda bundle operation.")
    if parent["status"] == "ACTIVE":
        executor.verify(session, manifest, parent)
        executor.verify(session, manifest, role)
    elif parent["status"] == "CANCELLED":
        if parent.get("id") is not None or parent.get("created") is not False:
            raise ValueError("Cancelled Lambda creation has uncertain evidence.")
    elif parent["status"] not in ("DELETE_PENDING", "DELETION_ASSUMED"):
        raise ValueError("Lambda creation or deletion is uncertain; investigate before cleanup.")
    if parent["status"] in ("DELETE_PENDING", "DELETION_ASSUMED") and (
            parent.get("delete_verified") is not True or parent.get("delete_acknowledged") is not True):
        raise ValueError("Lambda deletion outcome is unknown; manual investigation required.")
    if role["status"] not in ("ACTIVE", "DELETE_PENDING", "DELETION_ASSUMED"):
        raise ValueError("Managed Lambda role is unverified or uncertain.")
    if role["status"] == "DELETE_PENDING" and (
            role.get("delete_verified") is not True or role.get("delete_acknowledged") is not True):
        raise ValueError("IAM role deletion outcome is unknown; manual investigation required.")
    if role["status"] == "DELETION_ASSUMED" and (
            role.get("delete_verified") is not True or role.get("delete_acknowledged") is not True or
            not executor.asg_absence_observed(role) or
            executor.handler_for(ROLE_KIND).exists(session, role["id"])):
        raise ValueError("IAM role absence evidence is invalid.")
    if dry_run:
        return
    if parent["status"] == "ACTIVE":
        executor.verify(session, manifest, parent)
        parent.update(status="DELETE_PENDING", delete_verified=True)
        manifests.save(root, manifest)
        executor.guard(session)
        executor.handler_for("lambda").delete(session, parent["id"])
        parent["delete_acknowledged"] = True
        manifests.save(root, manifest)
    if parent["status"] == "DELETE_PENDING":
        _wait_observation(lambda: observe_deletion(session, root, manifest, parent))
    if parent["status"] == "DELETION_ASSUMED" and (
            not executor.asg_absence_observed(parent) or
            executor.handler_for("lambda").exists(session, parent["id"])):
        raise ValueError("Lambda absence is unverified; IAM role cleanup is blocked.")
    if role["status"] == "ACTIVE":
        handler = executor.verify(session, manifest, role)
        handler.ensure_deletable(session, role["id"])
        role.update(status="DELETE_PENDING", delete_verified=True)
        manifests.save(root, manifest)
        executor.guard(session)
        handler.delete(session, role["id"])
        role["delete_acknowledged"] = True
        manifests.save(root, manifest)
    if role["status"] == "DELETE_PENDING":
        _wait_observation(lambda: _observe_role(session, root, manifest, role))


def change(session, root, manifest, resources, operation, changes, dry_run):
    manifest = manifests.load(root, manifest["run_id"])
    if any(item.get("type") == ROLE_KIND for item in manifest["resources"]):
        return change_managed(session, root, manifest, resources, operation, changes, dry_run)
    if len(manifest["resources"]) != 1 or len(resources) != 1 or \
            resources[0].get("key") != manifest["resources"][0].get("key"):
        raise ValueError("Select exactly one tracked Lambda function.")
    item = manifest["resources"][0]
    _evidence(session, manifest, item)
    handler = executor.handler_for("lambda")
    if item["status"] == "ACTIVE":
        executor.verify(session, manifest, item)
    elif operation != "delete" or item["status"] != "DELETE_PENDING" or \
            item.get("delete_verified") is not True or item.get("delete_acknowledged") is not True:
        raise ValueError("Lambda operation is pending or uncertain; investigate before continuing.")
    if dry_run:
        return
    if operation == "tag":
        executor.verify(session, manifest, item)
        item.update(status="TAG_PENDING", pending_tags=changes)
        manifests.save(root, manifest)
        executor.guard(session)
        handler.update_tags(session, item["id"], changes)
        item["tag_acknowledged"] = True
        manifests.save(root, manifest)
        _reconcile_tag_revision(session, root, manifest, item, handler)
        actual = handler.read_tags(session, item["id"])
        if any((key in actual if value is None else actual.get(key) != value)
               for key, value in changes.items()):
            raise ValueError("Lambda tag readback did not match; outcome remains pending.")
        executor.verify(session, manifest, item, statuses=("TAG_PENDING",))
        item["status"] = "ACTIVE"
        del item["pending_tags"]
        item.pop("tag_acknowledged", None)
        manifests.save(root, manifest)
        return
    if item["status"] == "ACTIVE":
        executor.verify(session, manifest, item)
        item.update(status="DELETE_PENDING", delete_verified=True)
        manifests.save(root, manifest)
        executor.guard(session)
        handler.delete(session, item["id"])
        item["delete_acknowledged"] = True
        manifests.save(root, manifest)
    deadline = executor.monotonic() + 300
    while not observe_deletion(session, root, manifest, item):
        remaining = deadline - executor.monotonic()
        if remaining <= 0:
            raise ValueError("Lambda deletion remains pending; use status --recover.")
        executor.sleep(min(60, remaining))


def recover(session, root, manifest):
    if any(item.get("type") == ROLE_KIND for item in manifest["resources"]):
        return recover_managed(session, root, manifest)
    if len(manifest["resources"]) != 1 or manifest["resources"][0].get("type") != "lambda":
        raise ValueError("Lambda manifest is invalid.")
    item = manifest["resources"][0]
    label = item.get("id") or item.get("key")
    status = item.get("status")
    if status == "DELETE_PENDING":
        if item.get("delete_acknowledged") is not True:
            return [f"{label}: delete outcome unknown; manual investigation required"], True
        done = observe_deletion(session, root, manifest, item)
        return [f"{label}: deletion {'assumed, not proven' if done else 'still pending'}"], not done
    if status in ("INIT_TAG_PENDING", "TAG_PENDING"):
        _evidence(session, manifest, item)
        changes = item.get("pending_tags")
        if not isinstance(changes, dict) or not changes:
            return [f"{label}: tag outcome unknown; manual investigation required"], True
        if status == "INIT_TAG_PENDING" and not _initial_tags_observed(session, root, manifest, item):
            return [f"{label}: initial tags unverified; manual investigation required"], True
        if status == "TAG_PENDING" and item.get("tag_acknowledged") is True:
            _reconcile_tag_revision(session, root, manifest, item, executor.handler_for("lambda"))
        handler = executor.verify(session, manifest, item, statuses=(status,))
        actual = handler.read_tags(session, item["id"])
        if any((k in actual if v is None else actual.get(k) != v) for k, v in changes.items()):
            return [f"{label}: tag outcome unverified; manual investigation required"], True
        item["status"] = "ACTIVE"
        del item["pending_tags"]
        item.pop("tag_acknowledged", None)
        manifests.save(root, manifest)
        return [f"{label}: verified active"], False
    if status in ("CREATING", "UNVERIFIED"):
        return [f"{label}: creation outcome uncertain; manual investigation required"], True
    if status == "DELETION_ASSUMED":
        return [f"{label}: deletion assumed, not proven"], False
    return [], False


def recover_managed(session, root, manifest):
    parent, role = _managed_graph(manifest)
    if manifest.get("account") != executor.guard(session).get("Account") or \
            manifest.get("region") != session.region_name:
        raise ValueError("Manifest account or region does not match the caller.")
    results = []
    unresolved = False
    if role["status"] == "UNVERIFIED" and role.get("created") is True:
        handler = executor.verify(session, manifest, role, statuses=("UNVERIFIED",))
        expected = role.get("initial_tags")
        if not isinstance(expected, dict) or not _initial_role_tags_match(session, handler, role, expected):
            return [f"{role['id']}: initial role tags unverified; manual investigation required"], True
        role["status"] = "ACTIVE"
        del role["initial_tags"]
        manifests.save(root, manifest)
        results.append(f"{role['id']}: verified active")
    for item in (parent, role):
        status = item["status"]
        label = item.get("id") or item["key"]
        if status == "PLANNED":
            item["status"] = "CANCELLED"
            manifests.save(root, manifest)
            results.append(f"{label}: unstarted operation cancelled")
        elif status == "DELETE_PENDING":
            if item.get("delete_acknowledged") is not True:
                results.append(f"{label}: delete outcome unknown; manual investigation required")
                unresolved = True
            else:
                done = observe_deletion(session, root, manifest, item) if item is parent else \
                    _observe_role(session, root, manifest, item)
                results.append(f"{label}: deletion {'assumed, not proven' if done else 'still pending'}")
                unresolved = unresolved or not done
        elif status in ("INIT_TAG_PENDING", "TAG_PENDING"):
            if item is parent:
                if role["status"] != "ACTIVE":
                    results.append(f"{label}: managed role is not verified active")
                    unresolved = True
                    continue
                executor.verify(session, manifest, role)
            changes = item.get("pending_tags")
            if not isinstance(changes, dict) or not changes:
                results.append(f"{label}: tag outcome unknown; manual investigation required")
                unresolved = True
                continue
            if status == "INIT_TAG_PENDING" and not _initial_tags_observed(session, root, manifest, item):
                results.append(f"{label}: initial tags unverified; manual investigation required")
                unresolved = True
                continue
            if status == "TAG_PENDING" and item is parent and item.get("tag_acknowledged") is True:
                _reconcile_tag_revision(session, root, manifest, item, executor.handler_for("lambda"))
            handler = executor.verify(session, manifest, item, statuses=(status,))
            actual = handler.read_tags(session, item["id"])
            if any((k in actual if v is None else actual.get(k) != v) for k, v in changes.items()):
                results.append(f"{label}: tags unverified; manual investigation required")
                unresolved = True
                continue
            item["status"] = "ACTIVE"
            del item["pending_tags"]
            item.pop("tag_acknowledged", None)
            manifests.save(root, manifest)
            results.append(f"{label}: verified active")
        elif status in ("CREATING", "UNVERIFIED"):
            results.append(f"{label}: creation outcome uncertain; manual investigation required")
            unresolved = True
    if parent["status"] in ("CANCELLED", "DELETION_ASSUMED") and role["status"] == "ACTIVE":
        results.append(f"{role['id']}: tracked role requires cleanup; repeat delete")
        unresolved = True
    return results, unresolved
