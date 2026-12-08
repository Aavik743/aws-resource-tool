"""Disposable ECR repository with best-effort creation timestamp checks."""

from datetime import datetime

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency


class ECRHandler:
    @staticmethod
    def client(session):
        return session.client("ecr", config=Config(retries={"total_max_attempts": 1}))

    @staticmethod
    def name(session, resource_id: str) -> str:
        prefix = f"arn:aws:ecr:{session.region_name}:325880643273:repository/"
        if not resource_id.startswith(prefix) or not resource_id[len(prefix):]:
            raise ValueError("Repository ARN does not match the allowed account and region.")
        return resource_id[len(prefix):]

    @staticmethod
    def identity(repository: dict) -> str:
        created = repository.get("createdAt")
        if not isinstance(created, datetime) or created.tzinfo is None:
            raise ValueError("Repository creation timestamp is missing.")
        return created.isoformat()

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("An ECR repository does not accept dependencies.")
        repository = self.client(session).create_repository(
            repositoryName=name,
            tags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
        )["repository"]
        arn = repository.get("repositoryArn")
        if not isinstance(arn, str) or not arn:
            raise ValueError("Create returned no repository ARN; outcome remains uncertain.")
        if self.name(session, arn) != name:
            raise ValueError("Create returned a different repository; outcome remains uncertain.")
        created = repository.get("createdAt")
        identity = created.isoformat() if isinstance(created, datetime) and created.tzinfo else ""
        return CreatedResource(arn, identity)

    def repository(self, session, resource_id: str) -> dict:
        name = self.name(session, resource_id)
        repositories = self.client(session).describe_repositories(
            registryId="325880643273", repositoryNames=[name]
        )["repositories"]
        if len(repositories) != 1 or repositories[0].get("repositoryArn") != resource_id:
            raise ValueError("The exact tracked repository could not be verified.")
        return repositories[0]

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        return self.identity(self.repository(session, resource_id)) == identity

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        self.name(session, resource_id)
        response = self.client(session).list_tags_for_resource(resourceArn=resource_id)
        return {tag["Key"]: tag["Value"] for tag in response.get("tags", [])}

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        self.name(session, resource_id)
        client = self.client(session)
        remove = sorted(key for key, value in changes.items() if value is None)
        add = [{"Key": key, "Value": value} for key, value in sorted(changes.items())
               if value is not None]
        if remove:
            client.untag_resource(resourceArn=resource_id, tagKeys=remove)
        if add:
            client.tag_resource(resourceArn=resource_id, tags=add)

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_repository(
            registryId="325880643273", repositoryName=self.name(session, resource_id),
            force=False,
        )

    def exists(self, session, resource_id: str) -> bool:
        try:
            self.repository(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "RepositoryNotFoundException":
                return False
            raise
        return True
