"""Private instance launch and generated-child evidence primitives."""

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable

from botocore.exceptions import ClientError

from .ec2_volume import VolumeHandler
from .vpc import EC2ResourceHandler, _tags
from ..models import Dependency


@dataclass(frozen=True)
class InstanceReceipt:
    """Instance ID and creation evidence returned by RunInstances."""

    resource_id: str
    identity: str
    generated: dict


class InstanceHandler(EC2ResourceHandler):
    kind = "ec2-instance"

    def validate_plan_dependencies(self, kinds: list[str]) -> None:
        if sorted(kinds) != ["security-group", "subnet", "vpc"]:
            raise ValueError("An instance requires one dedicated VPC, subnet, and security group.")

    def exists(self, session, resource_id: str) -> bool:
        self.instance(session, resource_id)
        return True

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or expected.get("InstanceId") != resource_id:
            return False
        instance = self.instance(session, resource_id)
        launch_time = instance.get("LaunchTime")
        state = instance.get("State")
        return isinstance(launch_time, datetime) and launch_time.utcoffset() is not None and \
            expected.get("LaunchTime") == launch_time.isoformat() and \
            all(expected.get(key) == instance.get(key)
                for key in ("ImageId", "ClientToken", "VpcId", "SubnetId")) and \
            isinstance(state, dict) and state.get("Name") in ("pending", "running", "stopped")

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        tags = self.instance(session, resource_id).get("Tags")
        if not isinstance(tags, list) or any(
                not isinstance(tag, dict) or not isinstance(tag.get("Key"), str) or
                not isinstance(tag.get("Value"), str) for tag in tags):
            raise ValueError("Instance tags are unverified.")
        return {tag["Key"]: tag["Value"] for tag in tags}

    @staticmethod
    def _owns(resource: dict, field: str, ownership: dict[str, str]) -> bool:
        tags = resource.get(field)
        if not isinstance(tags, list) or any(not isinstance(tag, dict) for tag in tags):
            return False
        actual = {tag.get("Key"): tag.get("Value") for tag in tags}
        return all(actual.get(key) == value for key, value in ownership.items())

    def image(self, session, image_id: str) -> dict:
        images = self.client(session).describe_images(ImageIds=[image_id]).get("Images")
        if not isinstance(images, list) or len(images) != 1:
            raise ValueError("The approved AMI could not be verified.")
        image = images[0]
        if image.get("ImageId") != image_id or image.get("State") != "available" or \
                image.get("RootDeviceType") != "ebs":
            raise ValueError("The approved AMI must be available and EBS-backed.")
        root = image.get("RootDeviceName")
        mappings = image.get("BlockDeviceMappings")
        if not isinstance(root, str) or not root or not isinstance(mappings, list):
            raise ValueError("AMI block-device evidence is incomplete.")
        devices = {}
        for item in mappings:
            if not isinstance(item, dict):
                raise ValueError("AMI block-device mapping is invalid.")
            if item.get("NoDevice") is not None:
                continue
            ebs = item.get("Ebs")
            name = item.get("DeviceName")
            if ebs is None:
                continue
            if not isinstance(name, str) or not name or name in devices or not isinstance(ebs, dict) \
                    or not isinstance(ebs.get("SnapshotId"), str) or not ebs["SnapshotId"]:
                raise ValueError("AMI EBS mapping lacks a unique device or snapshot.")
            devices[name] = ebs["SnapshotId"]
        if root not in devices:
            raise ValueError("AMI root EBS mapping could not be verified.")
        return {"image_id": image_id, "root": root, "devices": devices}

    def availability_zone(self, session, instance_type: str) -> str:
        client = self.client(session)
        zones = client.describe_availability_zones().get("AvailabilityZones")
        if not isinstance(zones, list):
            raise ValueError("Availability Zone listing is incomplete.")
        available = {
            zone["ZoneName"] for zone in zones
            if isinstance(zone, dict) and isinstance(zone.get("ZoneName"), str) and zone["ZoneName"]
            and zone.get("RegionName") == session.region_name and zone.get("State") == "available"
            and zone.get("ZoneType") == "availability-zone"
            and zone.get("OptInStatus") in ("opt-in-not-required", "opted-in")
        }
        offerings = set()
        token = None
        seen_tokens = set()
        for _ in range(1000):
            params = {"LocationType": "availability-zone",
                      "Filters": [{"Name": "instance-type", "Values": [instance_type]}]}
            if token is not None:
                params["NextToken"] = token
            response = client.describe_instance_type_offerings(**params)
            items = response.get("InstanceTypeOfferings")
            if not isinstance(items, list) or any(
                    not isinstance(item, dict) or item.get("InstanceType") != instance_type
                    or item.get("LocationType") != "availability-zone"
                    or not isinstance(item.get("Location"), str) or not item["Location"]
                    for item in items):
                raise ValueError("Instance type offerings response is incomplete.")
            offerings.update(item["Location"] for item in items)
            token = response.get("NextToken")
            if token is None:
                choices = sorted(available & offerings)
                if not choices:
                    raise ValueError("No compatible availability zone is available for this instance type.")
                return choices[0]
            if not isinstance(token, str) or not token or token in seen_tokens:
                raise ValueError("Instance type offerings pagination is invalid.")
            seen_tokens.add(token)
        raise ValueError("Instance type offerings listing exceeded the page limit.")

    def launch(self, session, name: str, tags: dict[str, str], dependencies: dict[str, Dependency],
               image: dict, instance_type: str) -> InstanceReceipt:
        by_kind = {item.kind: item.resource_id for item in dependencies.values()}
        if len(dependencies) != 3 or set(by_kind) != {"vpc", "subnet", "security-group"} or \
                not all(isinstance(value, str) and value for value in by_kind.values()):
            raise ValueError("Instance requires dedicated VPC, subnet, and security-group dependencies.")
        devices = image.get("devices")
        image_id = image.get("image_id")
        if not isinstance(devices, dict) or not devices or image.get("root") not in devices or \
                any(not isinstance(device, str) or not device or not isinstance(snapshot, str) or not snapshot
                    for device, snapshot in devices.items()) or \
                not isinstance(image_id, str) or not image_id or not isinstance(instance_type, str) \
                or not instance_type:
            raise ValueError("Approved AMI and instance type are required.")
        response = self.client(session).run_instances(
            ImageId=image_id, InstanceType=instance_type, MinCount=1, MaxCount=1, ClientToken=name,
            NetworkInterfaces=[{
                "DeviceIndex": 0, "SubnetId": by_kind["subnet"], "Groups": [by_kind["security-group"]],
                "AssociatePublicIpAddress": False, "DeleteOnTermination": True,
            }],
            BlockDeviceMappings=[
                {"DeviceName": device, "Ebs": {"DeleteOnTermination": True}}
                for device in sorted(devices)
            ],
            TagSpecifications=[_tags(tags, kind, name)[0]
                               for kind in ("instance", "network-interface", "volume")],
        )
        instances = response.get("Instances")
        if not isinstance(instances, list) or len(instances) != 1 or not isinstance(instances[0], dict):
            return InstanceReceipt("", "", {"network_interfaces": [], "volumes": []})
        instance = instances[0]
        resource_id = instance.get("InstanceId")
        if not isinstance(resource_id, str):
            resource_id = ""
        launch_time = instance.get("LaunchTime")
        identity = ""
        if isinstance(launch_time, datetime) and launch_time.utcoffset() is not None:
            identity = json.dumps({
                "InstanceId": resource_id, "LaunchTime": launch_time.isoformat(),
                "ImageId": image_id, "ClientToken": name, "VpcId": by_kind["vpc"],
                "SubnetId": by_kind["subnet"], "SecurityGroupId": by_kind["security-group"],
                "Devices": devices,
            }, sort_keys=True, separators=(",", ":"))
        return InstanceReceipt(resource_id, identity, self._known_children(instance))

    @staticmethod
    def _known_children(instance: dict) -> dict:
        interfaces = instance.get("NetworkInterfaces")
        mappings = instance.get("BlockDeviceMappings")
        interface_ids = [item["NetworkInterfaceId"] for item in interfaces
                         if isinstance(item, dict) and isinstance(item.get("NetworkInterfaceId"), str)
                         and item["NetworkInterfaceId"]] if isinstance(interfaces, list) else []
        volume_ids = [item["Ebs"]["VolumeId"] for item in mappings
                      if isinstance(item, dict) and isinstance(item.get("Ebs"), dict)
                      and isinstance(item["Ebs"].get("VolumeId"), str) and item["Ebs"]["VolumeId"]
                      ] if isinstance(mappings, list) else []
        return {"network_interfaces": interface_ids, "volumes": volume_ids}

    def instance(self, session, resource_id: str) -> dict:
        reservations = self.client(session).describe_instances(InstanceIds=[resource_id]).get("Reservations")
        if not isinstance(reservations, list) or any(
                not isinstance(reservation, dict) or not isinstance(reservation.get("Instances"), list)
                for reservation in reservations):
            raise ValueError("Instance state is unverified.")
        instances = [instance for reservation in reservations for instance in reservation["Instances"]]
        if len(instances) != 1 or not isinstance(instances[0], dict) or \
                instances[0].get("InstanceId") != resource_id:
            raise ValueError("The exact tracked instance could not be verified.")
        return instances[0]

    def discover(self, session, resource_id: str, identity: str, ownership: dict[str, str],
                 launch_children: dict, checkpoint: Callable[[dict], None], *,
                 allow_missing_receipt: bool = False) -> dict:
        """Save observed IDs before any additional verification calls."""
        instance = self.instance(session, resource_id)
        known = self._known_children(instance)
        checkpoint({**known, "status": "UNVERIFIED"})
        if not isinstance(launch_children, dict) or any(
                not isinstance(launch_children.get(kind), list) or
                any(not isinstance(item, str) or not item for item in launch_children[kind]) or
                len(set(launch_children[kind])) != len(launch_children[kind]) or
                len(set(known[kind])) != len(known[kind]) or
                (not set(launch_children[kind]).issubset(known[kind]) if allow_missing_receipt
                 else sorted(known[kind]) != sorted(launch_children[kind]))
                for kind in ("network_interfaces", "volumes")):
            raise ValueError("Observed children do not match the RunInstances receipt.")
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("Instance creation identity is invalid.") from exc
        launch_time = instance.get("LaunchTime")
        if not isinstance(expected, dict) or not isinstance(launch_time, datetime) or \
                launch_time.utcoffset() is None or \
                expected.get("InstanceId") != resource_id or \
                expected.get("LaunchTime") != launch_time.isoformat() or any(
                    expected.get(key) != instance.get(key)
                    for key in ("ImageId", "ClientToken", "VpcId", "SubnetId")):
            raise ValueError("Instance creation identity changed.")
        if not self._owns(instance, "Tags", ownership):
            raise ValueError("Instance ownership tags changed.")
        interfaces = instance.get("NetworkInterfaces")
        mappings = instance.get("BlockDeviceMappings")
        if not isinstance(interfaces, list) or len(interfaces) != 1 or \
                not isinstance(mappings, list) or len(known["network_interfaces"]) != 1:
            raise ValueError("Generated interface or EBS mappings are incomplete.")
        interface = interfaces[0]
        attachment = interface.get("Attachment") if isinstance(interface, dict) else None
        if not isinstance(interface, dict) or interface.get("VpcId") != expected.get("VpcId") or \
                interface.get("SubnetId") != expected.get("SubnetId") or \
                interface.get("Association") or not isinstance(attachment, dict) or \
                attachment.get("DeleteOnTermination") is not True:
            raise ValueError("Generated network interface is not private or delete-on-termination.")
        groups = interface.get("Groups")
        if not isinstance(groups, list) or any(not isinstance(item, dict) for item in groups) or \
                {item.get("GroupId") for item in groups} != {
                expected.get("SecurityGroupId")}:
            raise ValueError("Generated network interface security group changed.")
        devices = expected.get("Devices")
        if not isinstance(devices, dict):
            raise ValueError("Expected AMI device mappings are missing.")
        actual = {}
        for mapping in mappings:
            if not isinstance(mapping, dict) or not isinstance(mapping.get("Ebs"), dict):
                raise ValueError("Instance EBS mappings are incomplete.")
            device, ebs = mapping.get("DeviceName"), mapping["Ebs"]
            if not isinstance(device, str) or device in actual or \
                    not isinstance(ebs.get("VolumeId"), str) or not ebs["VolumeId"] or \
                    ebs.get("DeleteOnTermination") is not True:
                raise ValueError("Instance EBS identity or delete-on-termination is unverified.")
            actual[device] = ebs["VolumeId"]
        if set(actual) != set(devices) or len(set(actual.values())) != len(actual):
            raise ValueError("Unexpected or missing instance EBS attachment.")
        interface_id = known["network_interfaces"][0]
        interfaces = self.client(session).describe_network_interfaces(
            NetworkInterfaceIds=[interface_id]).get("NetworkInterfaces")
        if not isinstance(interfaces, list) or len(interfaces) != 1 or not isinstance(interfaces[0], dict):
            raise ValueError("Generated interface identity is unverified.")
        observed_interface = interfaces[0]
        observed_attachment = observed_interface.get("Attachment")
        observed_groups = observed_interface.get("Groups")
        if observed_interface.get("NetworkInterfaceId") != interface_id or \
                observed_interface.get("VpcId") != expected.get("VpcId") or \
                observed_interface.get("SubnetId") != expected.get("SubnetId") or \
                observed_interface.get("Association") or not isinstance(observed_attachment, dict) or \
                observed_attachment.get("InstanceId") != resource_id or \
                observed_attachment.get("DeleteOnTermination") is not True or \
                not isinstance(observed_groups, list) or \
                any(not isinstance(group, dict) for group in observed_groups) or \
                {group.get("GroupId") for group in observed_groups} != {expected.get("SecurityGroupId")}:
            raise ValueError("Generated interface identity or attachment is unverified.")
        if not self._owns(observed_interface, "TagSet", ownership):
            raise ValueError("Generated interface ownership tags changed.")
        volumes = self.client(session).describe_volumes(VolumeIds=list(actual.values())).get("Volumes")
        if not isinstance(volumes, list) or len(volumes) != len(actual) or \
                any(not isinstance(volume, dict) for volume in volumes):
            raise ValueError("Generated volume identity is unverified.")
        by_id = {volume.get("VolumeId"): volume for volume in volumes}
        if set(by_id) != set(actual.values()):
            raise ValueError("Generated volume IDs do not match the instance.")
        volume_evidence = {}
        for device, volume_id in actual.items():
            volume = by_id[volume_id]
            created_at = volume.get("CreateTime")
            attachments = volume.get("Attachments")
            if volume.get("SnapshotId") != devices[device] or not isinstance(created_at, datetime) or \
                    created_at.utcoffset() is None or not isinstance(attachments, list) or \
                    not isinstance(volume.get("AvailabilityZone"), str) or not volume["AvailabilityZone"] or \
                    len(attachments) != 1 or not isinstance(attachments[0], dict) or \
                    attachments[0].get("InstanceId") != resource_id or \
                    attachments[0].get("Device") != device:
                raise ValueError("Generated volume identity or attachment is unverified.")
            if allow_missing_receipt and volume_id not in launch_children["volumes"] and \
                    abs(created_at - launch_time) > timedelta(minutes=15):
                raise ValueError("Generated volume creation time is inconsistent with instance launch.")
            if not self._owns(volume, "Tags", ownership):
                raise ValueError("Generated volume ownership tags changed.")
            volume_evidence[device] = {
                "id": volume_id, "created_at": created_at.isoformat(),
                "availability_zone": volume["AvailabilityZone"],
                "snapshot_id": devices[device], "delete_on_termination": True,
            }
        state = instance.get("State")
        if not isinstance(state, dict) or state.get("Name") not in ("pending", "running", "stopped"):
            raise ValueError("Instance state is not suitable for child verification.")
        return {"network_interfaces": known["network_interfaces"], "volumes": volume_evidence,
                "network_interface_delete_on_termination": True, "state": state["Name"],
                "missing_receipt_evidence": any(
                    set(known[kind]) != set(launch_children[kind])
                    for kind in ("network_interfaces", "volumes"))}

    def terminate(self, session, resource_id: str, identity: str, ownership: dict[str, str],
                  launch_children: dict, expected_children: dict, checkpoint: Callable[[dict], None], *,
                  allow_missing_receipt: bool = False) -> None:
        observed = self.discover(session, resource_id, identity, ownership, launch_children, checkpoint,
                                 allow_missing_receipt=allow_missing_receipt)
        if observed.get("network_interfaces") != expected_children.get("network_interfaces") or \
                observed.get("volumes") != expected_children.get("volumes") or \
                expected_children.get("network_interface_delete_on_termination") is not True or \
                observed.get("missing_receipt_evidence") != expected_children.get("missing_receipt_evidence"):
            raise ValueError("Instance generated children changed; termination refused.")
        response = self.client(session).terminate_instances(InstanceIds=[resource_id])
        transitions = response.get("TerminatingInstances")
        if not isinstance(transitions, list) or len(transitions) != 1 or \
                not isinstance(transitions[0], dict) or transitions[0].get("InstanceId") != resource_id or \
                not isinstance(transitions[0].get("CurrentState"), dict) or \
                transitions[0]["CurrentState"].get("Name") not in ("shutting-down", "terminated"):
            raise ValueError("Instance termination response is unverified; investigate manually.")

    def child_tags(self, session, children: dict) -> dict[str, dict[str, str]]:
        interfaces = children.get("network_interfaces")
        volumes = children.get("volumes")
        if not isinstance(interfaces, list) or len(interfaces) != 1 or \
                not isinstance(volumes, dict) or not volumes:
            raise ValueError("Generated children are unverified.")
        interface_id = interfaces[0]
        volume_ids = [volume.get("id") for volume in volumes.values() if isinstance(volume, dict)]
        if not isinstance(interface_id, str) or not interface_id or len(volume_ids) != len(volumes) or \
                any(not isinstance(item, str) or not item for item in volume_ids) or \
                len(set(volume_ids)) != len(volume_ids):
            raise ValueError("Generated child IDs are invalid.")
        interface_response = self.client(session).describe_network_interfaces(
            NetworkInterfaceIds=[interface_id]).get("NetworkInterfaces")
        volume_response = self.client(session).describe_volumes(VolumeIds=volume_ids).get("Volumes")
        if not isinstance(interface_response, list) or len(interface_response) != 1 or \
                not isinstance(interface_response[0], dict) or \
                interface_response[0].get("NetworkInterfaceId") != interface_id or \
                not isinstance(volume_response, list) or len(volume_response) != len(volume_ids) or \
                any(not isinstance(volume, dict) for volume in volume_response) or \
                {volume.get("VolumeId") for volume in volume_response} != set(volume_ids):
            raise ValueError("Generated child tag readback is unverified.")
        result = {}
        for resource_id, resource, field in [(interface_id, interface_response[0], "TagSet")] + [
                (volume["VolumeId"], volume, "Tags") for volume in volume_response]:
            tags = resource.get(field)
            if not isinstance(tags, list) or any(
                    not isinstance(tag, dict) or not isinstance(tag.get("Key"), str) or
                    not isinstance(tag.get("Value"), str) for tag in tags):
                raise ValueError("Generated child tag readback is unverified.")
            result[resource_id] = {tag["Key"]: tag["Value"] for tag in tags}
        return result

    def deletion_observation(self, session, resource_id: str, identity: str,
                             children: dict) -> tuple[bool, str]:
        """Observe termination and child absence without claiming confirmed deletion."""
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("Instance creation identity is invalid.") from exc
        if not isinstance(expected, dict) or expected.get("InstanceId") != resource_id or any(
                not isinstance(expected.get(key), str) or not expected[key]
                for key in ("VpcId", "SubnetId")):
            raise ValueError("Instance creation identity is invalid.")
        instance = self.instance(session, resource_id)
        launch_time = instance.get("LaunchTime")
        terminated = isinstance(instance.get("State"), dict) and instance["State"].get("Name") == "terminated"
        if not isinstance(launch_time, datetime) or launch_time.utcoffset() is None or \
                expected.get("LaunchTime") != launch_time.isoformat() or any(
                    expected.get(key) != instance.get(key)
                    for key in ("ImageId", "ClientToken")) or any(
                    expected.get(key) != instance.get(key)
                    for key in ("VpcId", "SubnetId") if not terminated or key in instance):
            raise ValueError("Instance creation identity changed.")
        if not terminated:
            return False, "instance termination not verified"
        interfaces = children.get("network_interfaces") if isinstance(children, dict) else None
        volumes = children.get("volumes") if isinstance(children, dict) else None
        devices = expected.get("Devices")
        if not isinstance(interfaces, list) or len(interfaces) != 1 or \
                not isinstance(interfaces[0], str) or not interfaces[0] or \
                not isinstance(volumes, dict) or not isinstance(devices, dict) or not devices or \
                set(volumes) != set(devices) or \
                children.get("network_interface_delete_on_termination") is not True:
            raise ValueError("Generated child deletion evidence is incomplete.")
        volume_ids = set()
        for device, volume in volumes.items():
            if not isinstance(volume, dict) or not isinstance(volume.get("id"), str) or \
                    not volume["id"] or volume["id"] in volume_ids or \
                    volume.get("delete_on_termination") is not True or \
                    volume.get("snapshot_id") != devices[device] or \
                    not isinstance(volume.get("created_at"), str) or \
                    not isinstance(volume.get("availability_zone"), str) or not volume["availability_zone"]:
                raise ValueError("Generated child deletion evidence is incomplete.")
            volume_ids.add(volume["id"])
        try:
            response = self.client(session).describe_network_interfaces(NetworkInterfaceIds=interfaces)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidNetworkInterfaceID.NotFound":
                raise
        else:
            observed = response.get("NetworkInterfaces")
            if not isinstance(observed, list) or response.get("NextToken"):
                return False, "network interface response incomplete"
            if observed:
                return False, "network interface still present or unverified"
        handler = VolumeHandler()
        for volume in volumes.values():
            volume_identity = json.dumps({
                "VolumeId": volume["id"], "CreateTime": volume["created_at"],
                "AvailabilityZone": volume["availability_zone"],
            }, sort_keys=True, separators=(",", ":"))
            absent, detail = handler.deletion_observation(session, volume["id"], volume_identity)
            if not absent:
                return False, f"{volume['id']}: {detail}"
        return True, "instance terminated; child absence is unverified"
