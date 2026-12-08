"""Disposable S3 bucket with best-effort, name-based ownership checks."""

import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from ..models import CreatedResource, Dependency
from ..safety import EXPECTED_ACCOUNT

PUBLIC_ACCESS_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


class S3Handler:
    @staticmethod
    def client(session):
        return session.client("s3", config=Config(retries={"total_max_attempts": 1}))

    @staticmethod
    def bucket_name(resource_id: str) -> str:
        prefix = "arn:aws:s3:::aws-resource-"
        if not resource_id.startswith(prefix):
            raise ValueError("Invalid tool bucket ARN.")
        suffix = resource_id[len(prefix):]
        try:
            if str(uuid.UUID(suffix)) != suffix:
                raise ValueError
        except ValueError as exc:
            raise ValueError("Invalid tool bucket name.") from exc
        return resource_id[len("arn:aws:s3:::"):]

    def head(self, session, resource_id: str) -> None:
        if session.get_partition_for_region(session.region_name) != "aws":
            raise ValueError("S3 buckets are supported only in the AWS commercial partition.")
        name = self.bucket_name(resource_id)
        result = self.client(session).head_bucket(Bucket=name, ExpectedBucketOwner=EXPECTED_ACCOUNT)
        region = result.get("BucketRegion") or result.get("ResponseMetadata", {}).get(
            "HTTPHeaders", {}).get("x-amz-bucket-region")
        if region != session.region_name:
            raise ValueError("Bucket region could not be verified.")

    def create(self, session, name: str, tags: dict[str, str],
               dependencies: dict[str, Dependency]) -> CreatedResource:
        if dependencies:
            raise ValueError("An S3 bucket does not accept dependencies.")
        if session.get_partition_for_region(session.region_name) != "aws":
            raise ValueError("S3 buckets are supported only in the AWS commercial partition.")
        resource_id = f"arn:aws:s3:::{name}"
        self.bucket_name(resource_id)
        client = self.client(session)
        try:
            client.head_bucket(Bucket=name, ExpectedBucketOwner=EXPECTED_ACCOUNT)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in ("404", "NoSuchBucket", "NotFound"):
                raise
        else:
            raise ValueError("Bucket name already exists; refusing creation.")
        args = {"Bucket": name}
        if session.region_name != "us-east-1":
            args["CreateBucketConfiguration"] = {"LocationConstraint": session.region_name}
        response = client.create_bucket(**args)
        request_id = response.get("ResponseMetadata", {}).get("RequestId")
        identity = f"bucket-name:{name};request-id:{request_id}" if request_id else ""
        return CreatedResource(resource_id, identity)

    def configure_public_access(self, session, resource_id: str) -> None:
        self.head(session, resource_id)
        if self.read_tags(session, resource_id):
            raise ValueError("Bucket already has tags; refusing to modify it.")
        self.client(session).put_public_access_block(
            Bucket=self.bucket_name(resource_id), ExpectedBucketOwner=EXPECTED_ACCOUNT,
            PublicAccessBlockConfiguration=PUBLIC_ACCESS_BLOCK,
        )

    def initialize_tags(self, session, resource_id: str, tags: dict[str, str]) -> None:
        self.head(session, resource_id)
        self.check_public_access(session, resource_id)
        if self.read_tags(session, resource_id):
            raise ValueError("Bucket already has tags; refusing to overwrite them.")
        self.client(session).put_bucket_tagging(
            Bucket=self.bucket_name(resource_id), ExpectedBucketOwner=EXPECTED_ACCOUNT,
            Tagging={"TagSet": [{"Key": key, "Value": value} for key, value in sorted(tags.items())]},
        )

    def check_public_access(self, session, resource_id: str) -> None:
        actual = self.client(session).get_public_access_block(
            Bucket=self.bucket_name(resource_id), ExpectedBucketOwner=EXPECTED_ACCOUNT,
        )["PublicAccessBlockConfiguration"]
        if any(actual.get(key) is not value for key, value in PUBLIC_ACCESS_BLOCK.items()):
            raise ValueError("Bucket public access block could not be verified.")

    def matches_identity(self, session, resource_id: str, identity: str) -> bool:
        prefix = f"bucket-name:{self.bucket_name(resource_id)};request-id:"
        if not identity.startswith(prefix) or not identity[len(prefix):]:
            return False
        self.head(session, resource_id)
        self.check_public_access(session, resource_id)
        return True

    def read_tags(self, session, resource_id: str) -> dict[str, str]:
        try:
            response = self.client(session).get_bucket_tagging(
                Bucket=self.bucket_name(resource_id), ExpectedBucketOwner=EXPECTED_ACCOUNT,
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchTagSet":
                raise
            return {}
        return {tag["Key"]: tag["Value"] for tag in response["TagSet"]}

    def update_tags(self, session, resource_id: str, changes: dict[str, str | None]) -> None:
        tags = self.read_tags(session, resource_id)
        for key, value in changes.items():
            if value is None:
                tags.pop(key, None)
            else:
                tags[key] = value
        self.client(session).put_bucket_tagging(
            Bucket=self.bucket_name(resource_id), ExpectedBucketOwner=EXPECTED_ACCOUNT,
            Tagging={"TagSet": [{"Key": key, "Value": value} for key, value in sorted(tags.items())]},
        )

    def delete(self, session, resource_id: str) -> None:
        self.client(session).delete_bucket(
            Bucket=self.bucket_name(resource_id), ExpectedBucketOwner=EXPECTED_ACCOUNT,
        )

    def exists(self, session, resource_id: str) -> bool:
        try:
            self.head(session, resource_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ("404", "NoSuchBucket", "NotFound"):
                raise ValueError("Bucket absence cannot be confirmed by HeadBucket.") from exc
            raise
        return True
