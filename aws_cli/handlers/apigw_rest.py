"""Regional API Gateway REST API handler."""

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency

_RETRIES = Config(retries={"total_max_attempts": 1})


class RestApiHandler:
    """Create isolated regional REST APIs without deployments or integrations."""

    @staticmethod
    def client(session):
        return session.client("apigateway", config=_RETRIES)

    @staticmethod
    def resource_arn(session, resource_id: str) -> str:
        partition = session.get_partition_for_region(session.region_name)
        if not isinstance(partition, str) or not partition:
            raise ValueError("API Gateway resource partition could not be verified.")
        return f"arn:{partition}:apigateway:{session.region_name}::/restapis/{resource_id}"

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("A REST API does not accept dependencies.")
        response = self.client(session).create_rest_api(
            name=name,
            description="Managed by aws-resource-tool; regional REST API without deployments",
            endpointConfiguration={"types": ["REGIONAL"]},
            disableExecuteApiEndpoint=True,
            tags=tags,
        )
        resource_id = response.get("id")
        created = response.get("createdDate")
        if not isinstance(resource_id, str) or not resource_id or created is None:
            return CreatedResource(resource_id or "", "")
        identity = json.dumps({
            "id": resource_id,
            "name": name,
            "createdDate": created.isoformat() if hasattr(created, "isoformat") else str(created),
            "endpointTypes": ["REGIONAL"],
            "disableExecuteApiEndpoint": True,
        }, sort_keys=True, separators=(",", ":"))
        return CreatedResource(resource_id, identity)

    def _api(self, session, resource_id: str) -> dict:
        response = self.client(session).get_rest_api(restApiId=resource_id)
        if response.get("id") != resource_id:
            raise ValueError("The exact tracked REST API could not be verified.")
        return response

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        try:
            expected = json.loads(identity)
        except (TypeError, json.JSONDecodeError):
            return False
        api = self._api(session, resource_id)
        created = api.get("createdDate")
        created_value = created.isoformat() if hasattr(created, "isoformat") else str(created)
        endpoint = api.get("endpointConfiguration", {})
        return expected == {
            "id": api.get("id"),
            "name": api.get("name"),
            "createdDate": created_value,
            "endpointTypes": endpoint.get("types", []),
            "disableExecuteApiEndpoint": api.get("disableExecuteApiEndpoint"),
        } and expected.get("id") == resource_id and expected.get("endpointTypes") == ["REGIONAL"] \
            and expected.get("disableExecuteApiEndpoint") is True

    def matches_creation_identity(self, session, resource_id: str, identity: str) -> bool:
        return self.matches_identity(session, resource_id, identity)

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        response = self.client(session).get_tags(
            resourceArn=self.resource_arn(session, resource_id)
        )
        tags = response.get("tags")
        if not isinstance(tags, dict) or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in tags.items()):
            raise ValueError("REST API tags could not be verified.")
        return tags

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        client = self.client(session)
        arn = self.resource_arn(session, resource_id)
        additions = {key: value for key, value in changes.items() if value is not None}
        removals = [key for key, value in changes.items() if value is None]
        if removals:
            client.untag_resource(resourceArn=arn, tagKeys=removals)
        if additions:
            client.tag_resource(resourceArn=arn, tags=additions)

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_rest_api(restApiId=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        try:
            self._api(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NotFoundException":
                return False
            raise
        return True
