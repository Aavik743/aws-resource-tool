"""Contract for explicitly registered resource handlers."""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class CreateSpec:
    """A user-approved operation and its prerequisite operation keys."""

    key: str
    kind: str
    dependencies: tuple[str, ...] = ()


@dataclass(frozen=True)
class CreatedResource:
    """AWS identifier and service-specific creation evidence."""

    resource_id: str
    identity: str


@dataclass(frozen=True)
class Dependency:
    """Verified prerequisite type and AWS identifier."""

    kind: str
    resource_id: str


class Handler(Protocol):
    """Handlers must not knowingly adopt existing resources.

    A create exception leaves the outcome unknown. Disable SDK retries for
    non-idempotent creates unless the service has an idempotency guarantee.
    Identity is non-secret creation evidence. S3, SQS and SNS request IDs and
    names, and ECR and SQS timestamps, are weaker than unique generation IDs.
    exists(False) must mean confirmed absence, not an error or a transient read.
    """

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource: ...

    def matches_identity(self, session, resource_id: str, identity: str) -> bool: ...

    def read_tags(self, session, resource_id: str) -> dict[str, str]: ...

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None: ...

    def delete(self, session, resource_id: str) -> None: ...

    def exists(self, session, resource_id: str) -> bool: ...
