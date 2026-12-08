"""Disposable DynamoDB table with a recorded table ID."""

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency


class DynamoDBHandler:
    @staticmethod
    def client(session):
        return session.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))

    @staticmethod
    def validate_arn(session, resource_id: str) -> None:
        prefix = f"arn:aws:dynamodb:{session.region_name}:325880643273:table/"
        if not resource_id.startswith(prefix) or not resource_id[len(prefix):]:
            raise ValueError("Table ARN does not match the allowed account and region.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("A DynamoDB table does not accept dependencies.")
        table = self.client(session).create_table(
            TableName=name,
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            BillingMode="PAY_PER_REQUEST",
            Tags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
        )["TableDescription"]
        arn = table.get("TableArn")
        if not isinstance(arn, str) or not arn:
            raise ValueError("Create returned no table ARN; outcome remains uncertain.")
        self.validate_arn(session, arn)
        if arn.rsplit("/", 1)[-1] != name:
            raise ValueError("Create returned a different table; outcome remains uncertain.")
        return CreatedResource(arn, table.get("TableId", ""))

    def table(self, session, resource_id: str) -> dict:
        self.validate_arn(session, resource_id)
        table = self.client(session).describe_table(TableName=resource_id)["Table"]
        if table.get("TableArn") != resource_id:
            raise ValueError("The exact tracked table could not be verified.")
        return table

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        table = self.table(session, resource_id)
        if table.get("TableStatus") != "ACTIVE":
            raise ValueError("Table is not ready for mutation.")
        return table.get("TableId") == identity

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        client = self.client(session)
        result = {}
        token = None
        while True:
            args = {"ResourceArn": resource_id}
            if token:
                args["NextToken"] = token
            response = client.list_tags_of_resource(**args)
            result.update({tag["Key"]: tag["Value"] for tag in response.get("Tags", [])})
            token = response.get("NextToken")
            if not token:
                return result

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        client = self.client(session)
        remove = sorted(key for key, value in changes.items() if value is None)
        add = [{"Key": key, "Value": value} for key, value in sorted(changes.items())
               if value is not None]
        if remove:
            client.untag_resource(ResourceArn=resource_id, TagKeys=remove)
        if add:
            client.tag_resource(ResourceArn=resource_id, Tags=add)

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_table(TableName=resource_id)

    def exists(self, session, resource_id: str) -> bool:
        try:
            self.table(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                raise ValueError("Table absence is not confirmed by an eventually consistent read.") from exc
            raise
        return True
