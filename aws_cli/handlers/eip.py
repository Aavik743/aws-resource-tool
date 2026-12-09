"""Explicit, tracked Elastic IP allocations."""

from botocore.exceptions import ClientError

from .vpc import EC2ResourceHandler, _tags
from ..models import CreatedResource, Dependency


class ElasticIPHandler(EC2ResourceHandler):
    kind = "eip"
    id_field = "AllocationId"
    describe_operation = "describe_addresses"
    describe_parameter = "AllocationIds"
    collection = "Addresses"
    resource_type = "elastic-ip"
    identity_fields = ("AllocationId", "PublicIp", "Domain")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("An Elastic IP does not accept dependencies.")
        response = self.client(session).allocate_address(
            Domain="vpc", TagSpecifications=_tags(tags, self.resource_type, name)
        )
        allocation_id = response["AllocationId"]
        if not response.get("PublicIp") or response.get("Domain") != "vpc":
            return CreatedResource(allocation_id, "")
        return CreatedResource(allocation_id, self._identity(response))

    def delete(self, session, resource_id: str) -> None:
        address = self._resource(session, resource_id)
        if address is None:
            raise ValueError("The tracked Elastic IP could not be verified before release.")
        if any(address.get(key) for key in
               ("AssociationId", "InstanceId", "NetworkInterfaceId", "PrivateIpAddress")):
            raise ValueError("The Elastic IP is associated; refusing release.")
        self.client(session).release_address(AllocationId=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        try:
            return self._resource(session, resource_id) is not None
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvalidAllocationID.NotFound":
                return False
            raise
