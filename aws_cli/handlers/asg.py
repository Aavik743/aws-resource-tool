"""Auto Scaling group and its private launch-template child."""

import json
import re
from collections import Counter

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency
from .vpc import _tags

_RETRIES = Config(retries={"total_max_attempts": 1})


def _encoded(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _dependencies(dependencies: dict[str, Dependency], kinds: list[str]) -> dict[str, str]:
    values = list(dependencies.values())
    if Counter(item.kind for item in values) != Counter(kinds) or any(
            not isinstance(item.resource_id, str) or not item.resource_id for item in values):
        raise ValueError("The managed ASG dependencies are incomplete.")
    return {item.kind: item.resource_id for item in values}


class LaunchTemplateHandler:
    @staticmethod
    def client(session):
        return session.client("ec2", config=_RETRIES)

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if Counter(kinds) != Counter(["vpc", "subnet", "security-group"]):
            raise ValueError("A launch template requires its dedicated network.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("A launch template is an internal ASG child.")

    def create_for_bundle(self, session, name: str, tags: dict[str, str],
                          dependencies: dict[str, Dependency], image: dict,
                          instance_type: str) -> CreatedResource:
        values = _dependencies(dependencies, ["vpc", "subnet", "security-group"])
        image_id = image.get("image_id")
        if not isinstance(image_id, str) or not image_id or not isinstance(instance_type, str) or not instance_type:
            raise ValueError("An approved AMI and instance type are required.")
        data = {
            "ImageId": image_id,
            "InstanceType": instance_type,
            "NetworkInterfaces": [{
                "DeviceIndex": 0, "Groups": [values["security-group"]],
                "AssociatePublicIpAddress": False, "DeleteOnTermination": True,
            }],
        }
        response = self.client(session).create_launch_template(
            ClientToken=name, LaunchTemplateName=name, LaunchTemplateData=data,
            TagSpecifications=_tags(tags, "launch-template", name),
        )
        template = response.get("LaunchTemplate")
        if not isinstance(template, dict):
            return CreatedResource("", "")
        resource_id = template.get("LaunchTemplateId")
        if not isinstance(resource_id, str) or not resource_id:
            return CreatedResource("", "")
        if template.get("LaunchTemplateName") != name or response.get("Warning"):
            return CreatedResource(resource_id, "")
        return CreatedResource(resource_id, _encoded({
            "id": resource_id, "name": name, "image": image_id,
            "instance_type": instance_type, "security_group": values["security-group"],
        }))

    def _template(self, session, resource_id: str) -> dict | None:
        try:
            response = self.client(session).describe_launch_templates(LaunchTemplateIds=[resource_id])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvalidLaunchTemplateId.NotFound":
                return None
            raise
        values = response.get("LaunchTemplates")
        if not isinstance(values, list) or response.get("NextToken"):
            raise ValueError("Launch template description is incomplete.")
        if not values:
            return None
        if len(values) != 1 or not isinstance(values[0], dict) or values[0].get("LaunchTemplateId") != resource_id:
            raise ValueError("The exact launch template could not be verified.")
        return values[0]

    def exists(self, session, resource_id: str) -> bool:
        return self._template(session, resource_id) is not None

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or expected.get("id") != resource_id:
            return False
        template = self._template(session, resource_id)
        if template is None or template.get("LaunchTemplateName") != expected.get("name"):
            return False
        response = self.client(session).describe_launch_template_versions(
            LaunchTemplateId=resource_id, Versions=["1"])
        versions = response.get("LaunchTemplateVersions")
        if response.get("NextToken") or not isinstance(versions, list) or len(versions) != 1:
            return False
        version = versions[0]
        if not isinstance(version, dict) or version.get("LaunchTemplateId") != resource_id or \
                version.get("VersionNumber") != 1:
            return False
        data = version.get("LaunchTemplateData")
        if not isinstance(data, dict) or data.get("ImageId") != expected.get("image") or \
                data.get("InstanceType") != expected.get("instance_type"):
            return False
        interfaces = data.get("NetworkInterfaces")
        return isinstance(interfaces, list) and len(interfaces) == 1 and \
            isinstance(interfaces[0], dict) and \
            interfaces[0].get("DeviceIndex") == 0 and \
            interfaces[0].get("Groups") == [expected.get("security_group")] and \
            interfaces[0].get("AssociatePublicIpAddress") is False

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        template = self._template(session, resource_id)
        if template is None or not isinstance(template.get("Tags"), list):
            raise ValueError("Launch template tags are unverified.")
        return {item["Key"]: item["Value"] for item in template["Tags"]}

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        additions = [{"Key": key, "Value": value} for key, value in changes.items() if value is not None]
        removals = [{"Key": key} for key, value in changes.items() if value is None]
        if additions:
            self.client(session).create_tags(Resources=[resource_id], Tags=additions)
        if removals:
            self.client(session).delete_tags(Resources=[resource_id], Tags=removals)

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_launch_template(LaunchTemplateId=resource_id)


class AutoScalingGroupHandler:
    @staticmethod
    def client(session):
        return session.client("autoscaling", config=_RETRIES)

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if Counter(kinds) != Counter(["vpc", "subnet", "security-group", "asg-launch-template"]):
            raise ValueError("An ASG requires dedicated networking and a launch template.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        raise ValueError("An ASG requires an existing service-linked role.")

    @staticmethod
    def role_name(arn: str) -> str:
        match = re.fullmatch(
            r"arn:aws:iam::325880643273:role/aws-service-role/autoscaling\.amazonaws\.com/"
            r"(AWSServiceRoleForAutoScaling(?:_[A-Za-z0-9_]+)?)", arn)
        if match is None:
            raise ValueError("Specify an existing Auto Scaling service-linked role ARN in the allowed account.")
        return match.group(1)

    @classmethod
    def verify_role(cls, session, arn: str) -> None:
        name = cls.role_name(arn)
        role = session.client("iam", config=_RETRIES).get_role(RoleName=name).get("Role")
        if not isinstance(role, dict) or role.get("Arn") != arn or role.get("RoleName") != name:
            raise ValueError("The specified Auto Scaling service-linked role could not be verified.")

    def create_for_bundle(self, session, name: str, tags: dict[str, str],
                          dependencies: dict[str, Dependency], role_arn: str) -> CreatedResource:
        values = _dependencies(dependencies, ["vpc", "subnet", "security-group", "asg-launch-template"])
        response = self.client(session).create_auto_scaling_group(
            AutoScalingGroupName=name,
            LaunchTemplate={"LaunchTemplateId": values["asg-launch-template"], "Version": "1"},
            VPCZoneIdentifier=values["subnet"], MinSize=0, DesiredCapacity=0, MaxSize=1,
            ServiceLinkedRoleARN=role_arn,
            Tags=[{"ResourceId": name, "ResourceType": "auto-scaling-group",
                   "Key": key, "Value": value, "PropagateAtLaunch": False}
                  for key, value in sorted({**tags, "Name": name}.items())],
        )
        request_id = response.get("ResponseMetadata", {}).get("RequestId")
        if not isinstance(request_id, str) or not request_id:
            return CreatedResource(name, "")
        return CreatedResource(name, _encoded({
            "name": name, "request_id": request_id, "subnet": values["subnet"],
            "template": values["asg-launch-template"], "role": role_arn,
        }))

    def _group(self, session, resource_id: str) -> dict | None:
        response = self.client(session).describe_auto_scaling_groups(
            AutoScalingGroupNames=[resource_id])
        groups = response.get("AutoScalingGroups")
        if not isinstance(groups, list) or response.get("NextToken"):
            raise ValueError("Auto Scaling group description is incomplete.")
        if not groups:
            return None
        if len(groups) != 1 or not isinstance(groups[0], dict) or \
                groups[0].get("AutoScalingGroupName") != resource_id:
            raise ValueError("The exact Auto Scaling group could not be verified.")
        return groups[0]

    @staticmethod
    def _matches(group: dict, expected: dict) -> bool:
        template = group.get("LaunchTemplate")
        return group.get("AutoScalingGroupName") == expected.get("name") and \
            group.get("VPCZoneIdentifier") == expected.get("subnet") and \
            group.get("MinSize") == 0 and group.get("DesiredCapacity") == 0 and \
            group.get("MaxSize") == 1 and group.get("Instances") == [] and \
            group.get("ServiceLinkedRoleARN") == expected.get("role") and \
            not group.get("WarmPoolConfiguration") and not group.get("MixedInstancesPolicy") and \
            isinstance(template, dict) and template.get("LaunchTemplateId") == expected.get("template") and \
            template.get("Version") == "1"

    def capture_identity(self, session, resource_id: str, identity: str) -> str:
        expected = json.loads(identity)
        group = self._group(session, resource_id)
        arn = group.get("AutoScalingGroupARN") if group is not None else None
        prefix = f"arn:aws:autoscaling:{session.region_name}:325880643273:autoScalingGroup:"
        if not isinstance(expected, dict) or expected.get("name") != resource_id or \
                group is None or not self._matches(group, expected) or not isinstance(arn, str) or \
                not arn.startswith(prefix) or not arn.endswith(f":autoScalingGroupName/{resource_id}"):
            raise ValueError("Auto Scaling group creation identity is unverified.")
        expected["arn"] = arn
        return _encoded(expected)

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or expected.get("name") != resource_id or not expected.get("arn"):
            return False
        group = self._group(session, resource_id)
        return group is not None and group.get("AutoScalingGroupARN") == expected["arn"] and \
            self._matches(group, expected)

    def exists(self, session, resource_id: str) -> bool:
        return self._group(session, resource_id) is not None

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        group = self._group(session, resource_id)
        if group is None or not isinstance(group.get("Tags"), list):
            raise ValueError("Auto Scaling group tags are unverified.")
        return {item["Key"]: item["Value"] for item in group["Tags"]}

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        additions = [{"ResourceId": resource_id, "ResourceType": "auto-scaling-group",
                      "Key": key, "Value": value, "PropagateAtLaunch": False}
                     for key, value in changes.items() if value is not None]
        removals = [{"ResourceId": resource_id, "ResourceType": "auto-scaling-group", "Key": key}
                    for key, value in changes.items() if value is None]
        if additions:
            self.client(session).create_or_update_tags(Tags=additions)
        if removals:
            self.client(session).delete_tags(Tags=removals)

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_auto_scaling_group(AutoScalingGroupName=resource_id, ForceDelete=False)
