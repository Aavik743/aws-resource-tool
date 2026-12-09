"""Standalone encrypted EBS volumes, distinct from instance-created disks."""

import json
from datetime import datetime

from botocore.exceptions import ClientError

from .vpc import EC2ResourceHandler, _tags
from ..models import CreatedResource, Dependency


class VolumeHandler(EC2ResourceHandler):
    kind = "ec2-volume"
    id_field = "VolumeId"
    describe_operation = "describe_volumes"
    describe_parameter = "VolumeIds"
    collection = "Volumes"
    resource_type = "volume"

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("A standalone volume does not accept dependencies.")
        zones = self.client(session).describe_availability_zones()["AvailabilityZones"]
        choices = sorted(zone["ZoneName"] for zone in zones
                         if zone.get("RegionName") == session.region_name
                         and zone.get("State") == "available"
                         and zone.get("ZoneType") == "availability-zone"
                         and zone.get("OptInStatus") in ("opt-in-not-required", "opted-in")
                         and isinstance(zone.get("ZoneName"), str) and zone["ZoneName"])
        if not choices:
            raise ValueError("No available standard Availability Zone could be verified.")
        volume = self.client(session).create_volume(
            AvailabilityZone=choices[0], Size=1, VolumeType="gp3", Encrypted=True,
            ClientToken=name, TagSpecifications=_tags(tags, "volume", name),
        )
        resource_id = volume.get("VolumeId")
        if not isinstance(resource_id, str):
            resource_id = ""
        created_at = volume.get("CreateTime")
        if not isinstance(created_at, datetime) or created_at.utcoffset() is None or \
                volume.get("AvailabilityZone") != choices[0]:
            return CreatedResource(resource_id, "")
        identity = json.dumps({
            "VolumeId": resource_id, "CreateTime": created_at.isoformat(),
            "AvailabilityZone": choices[0],
        }, sort_keys=True, separators=(",", ":"))
        return CreatedResource(resource_id, identity)

    def _resource(self, session, resource_id: str) -> dict:
        try:
            resource = super()._resource(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvalidVolume.NotFound":
                raise ValueError("Volume absence is unverified; investigate manually.") from exc
            raise
        if resource is None:
            raise ValueError("Volume absence is unverified; investigate manually.")
        return resource

    def matches_generation(self, session, resource_id: str, identity: str) -> bool:
        return self._matches_generation(self._resource(session, resource_id), resource_id, identity)

    @staticmethod
    def _matches_generation(volume: dict, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(expected, dict) or set(expected) != {"VolumeId", "CreateTime", "AvailabilityZone"} \
                or expected["VolumeId"] != resource_id or \
                not isinstance(expected["CreateTime"], str) or \
                not isinstance(expected["AvailabilityZone"], str) or not expected["AvailabilityZone"]:
            return False
        try:
            expected_time = datetime.fromisoformat(expected["CreateTime"])
        except ValueError:
            return False
        created_at = volume.get("CreateTime")
        if expected_time.utcoffset() is None or not isinstance(created_at, datetime) or \
                created_at.utcoffset() is None:
            return False
        # CreateVolume can report whole seconds while later reads include milliseconds.
        if expected_time.microsecond == 0:
            created_at = created_at.replace(microsecond=0)
        return volume.get("VolumeId") == resource_id and \
            volume.get("AvailabilityZone") == expected["AvailabilityZone"] and created_at == expected_time

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        if not self.matches_generation(session, resource_id, identity):
            return False
        return self._safe_state(self._resource(session, resource_id))

    def _safe_state(self, volume: dict) -> bool:
        return volume.get("Encrypted") is True and volume.get("Size") == 1 \
            and volume.get("VolumeType") == "gp3" and volume.get("Attachments") == [] \
            and volume.get("State") in ("creating", "available", "deleting", "deleted", "error")

    def state(self, session, resource_id: str) -> str:
        return self._resource(session, resource_id).get("State", "")

    def delete(self, session, resource_id: str) -> None:
        volume = self._resource(session, resource_id)
        if not self._safe_state(volume) or volume.get("State") != "available":
            raise ValueError("Only an available, unattached standalone volume can be deleted.")
        self.client(session).delete_volume(VolumeId=resource_id)

    def recycle_bin_status(self, session, resource_id: str, identity: str) -> str:
        """Report positive retention evidence without inferring permanent absence."""
        response = self._recycle_bin_response(session, resource_id)
        return self._recycle_bin_status(response, resource_id, identity)

    def _recycle_bin_response(self, session, resource_id: str) -> dict:
        client = self.client(session)
        try:
            return client.list_volumes_in_recycle_bin(VolumeIds=[resource_id])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidVolume.NotFound":
                raise

        matches = []
        seen_tokens = set()
        token = None
        for _ in range(1000):
            params = {"MaxResults": 500}
            if token is not None:
                params["NextToken"] = token
            page = client.list_volumes_in_recycle_bin(**params)
            volumes = page.get("Volumes")
            if not isinstance(volumes, list) or any(
                    not isinstance(volume, dict) or not isinstance(volume.get("VolumeId"), str)
                    or not volume["VolumeId"] for volume in volumes):
                raise ValueError("Recycle Bin listing is incomplete; deletion unverified.")
            matches.extend(volume for volume in volumes if volume["VolumeId"] == resource_id)
            token = page.get("NextToken")
            if token is None:
                return {"Volumes": matches}
            if not isinstance(token, str) or not token or token in seen_tokens:
                raise ValueError("Recycle Bin pagination is invalid; deletion unverified.")
            seen_tokens.add(token)
        raise ValueError("Recycle Bin listing exceeded the page limit; deletion unverified.")

    @staticmethod
    def _recycle_bin_status(response: dict, resource_id: str, identity: str) -> str:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("Volume creation identity is invalid.") from exc
        if not isinstance(expected, dict) or set(expected) != {"VolumeId", "CreateTime", "AvailabilityZone"} \
                or expected["VolumeId"] != resource_id or \
                not isinstance(expected["CreateTime"], str) or \
                not isinstance(expected["AvailabilityZone"], str) or not expected["AvailabilityZone"]:
            raise ValueError("Volume creation identity is invalid.")
        try:
            created = datetime.fromisoformat(expected["CreateTime"])
        except ValueError as exc:
            raise ValueError("Volume creation identity is invalid.") from exc
        if created.utcoffset() is None:
            raise ValueError("Volume creation identity is invalid.")
        volumes = response.get("Volumes")
        if response.get("NextToken") or not isinstance(volumes, list):
            return "Recycle Bin response incomplete; deletion unverified"
        if not volumes:
            return "not listed in Recycle Bin; deletion remains unverified"
        if len(volumes) != 1 or not isinstance(volumes[0], dict):
            return "Recycle Bin response ambiguous; deletion unverified"
        volume = volumes[0]
        exit_at = volume.get("RecycleBinExitTime")
        if not VolumeHandler._matches_generation(volume, resource_id, identity):
            return "Recycle Bin volume identity unverified"
        if not isinstance(exit_at, datetime) or exit_at.utcoffset() is None:
            return "Recycle Bin retention expiry unverified; storage charges may continue"
        return (f"Recycle Bin record found; retention exit {exit_at.isoformat()}; "
                "deletion unverified and storage charges may continue")

    def deletion_observation(self, session, resource_id: str, identity: str) -> tuple[bool, str]:
        """Check both services without treating absence as conclusive."""
        detail = self.recycle_bin_status(session, resource_id, identity)
        if detail != "not listed in Recycle Bin; deletion remains unverified":
            return False, detail
        try:
            response = self.client(session).describe_volumes(VolumeIds=[resource_id])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidVolume.NotFound":
                raise
        else:
            volumes = response.get("Volumes")
            if not isinstance(volumes, list) or response.get("NextToken"):
                return False, "EC2 volume response incomplete"
            if volumes:
                if len(volumes) != 1 or not isinstance(volumes[0], dict) or \
                        not self._matches_generation(volumes[0], resource_id, identity):
                    return False, "EC2 volume identity unverified"
                if volumes[0].get("State") != "deleted":
                    return False, "EC2 volume still present"
        return True, "not observed in EC2 or Recycle Bin; deletion unverified"

    def exists(self, session, resource_id: str) -> bool:
        if self.state(session, resource_id) == "deleted":
            raise ValueError("Volume deletion and Recycle Bin retention are unverified; investigate manually.")
        return True
