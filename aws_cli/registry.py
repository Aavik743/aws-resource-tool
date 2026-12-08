"""Resource catalog and evidence-based handler readiness."""

from .handlers.cloudformation import CloudFormationHandler
from .handlers.dynamodb import DynamoDBHandler
from .handlers.ecr import ECRHandler
from .handlers.iam_policy import IAMPolicyHandler
from .handlers.s3 import S3Handler
from .handlers.sns import SNSHandler
from .handlers.sqs import SQSHandler
from .handlers.vpc import (
    DhcpOptionsHandler,
    InternetGatewayHandler,
    NetworkAclHandler,
    RouteTableHandler,
    SecurityGroupHandler,
    SubnetHandler,
    VPCHandler,
)
from .models import Handler

HANDLERS: dict[str, Handler] = {"cloudformation": CloudFormationHandler(),
                                "dynamodb": DynamoDBHandler(), "ecr": ECRHandler(),
                                "s3": S3Handler(), "sqs": SQSHandler(), "sns": SNSHandler(),
                                "iam-policy": IAMPolicyHandler(),
                                "vpc": VPCHandler(), "security-group": SecurityGroupHandler(),
                                "dhcp-options": DhcpOptionsHandler(),
                                "subnet": SubnetHandler(),
                                "internet-gateway": InternetGatewayHandler(),
                                "network-acl": NetworkAclHandler(),
                                "route-table": RouteTableHandler()}
READINESS = {"cloudformation": "mock-tested", "dynamodb": "mock-tested",
             "ecr": "mock-tested", "s3": "mock-tested", "sqs": "mock-tested", "sns": "mock-tested",
             "iam-policy": "mock-tested", "vpc": "mock-tested",
             "security-group": "mock-tested", "subnet": "mock-tested",
             "internet-gateway": "mock-tested", "network-acl": "mock-tested",
             "route-table": "mock-tested", "dhcp-options": "mock-tested"}

BLOCKED = {
    "apigw-rest": "Identity, tagging and deletion verification are not implemented.",
    "apigw-http": "Identity, tagging and deletion verification are not implemented.",
    "ecs": "Immutable cluster identity and deletion verification are not implemented.",
    "lambda": "Scoped execution role and lifecycle safeguards are not implemented.",
    "stepfunctions": "Scoped execution role and lifecycle safeguards are not implemented.",
    "ses": "Explicit email identity and verification safeguards are not implemented.",
    "beanstalk": "Immutable application identity and deletion verification are not implemented.",
    "acm": "Explicit domain, validation and lifecycle safeguards are not implemented.",
    "bedrock": "Guardrail configuration and lifecycle safeguards are not implemented.",
    "efs": "File-system identity, asynchronous state and deletion safeguards are not implemented.",
}

CATALOG = (
    ("iam-policy", "Customer-managed IAM policy"),
    ("apigw-rest", "REST API Gateway API"),
    ("apigw-http", "HTTP API Gateway API"),
    ("bedrock", "Bedrock guardrail"),
    ("acm", "Public ACM certificate"),
    ("acm-pca", "Private certificate authority; costly"),
    ("cloudformation", "CloudFormation stack"),
    ("cloudfront", "CloudFront distribution; slow teardown"),
    ("directconnect", "Direct Connect gateway"),
    ("dynamodb", "On-demand DynamoDB table"),
    ("asg", "Auto Scaling group; requires networking and launch template"),
    ("ec2", "EC2 instance"),
    ("elb", "Application Load Balancer; requires networking"),
    ("efs", "EFS file system"),
    ("beanstalk", "Elastic Beanstalk application"),
    ("ecr", "ECR repository"),
    ("ecs", "ECS cluster"),
    ("eks", "EKS cluster; costly, requires networking"),
    ("lambda", "Lambda function; requires execution role"),
    ("rds", "RDS DB instance; costly"),
    ("redshift", "Redshift Serverless; costly"),
    ("route53", "Private hosted zone; requires VPC"),
    ("route53-resolver", "Resolver query log config; requires log destination"),
    ("ses", "SES email identity"),
    ("stepfunctions", "Standard state machine; requires execution role"),
    ("s3", "Private S3 bucket"),
    ("sns", "SNS topic"),
    ("sqs", "SQS queue"),
    ("vpc", "Dedicated IPv4 VPC"),
    ("dhcp-options", "AmazonProvidedDNS DHCP options; requires a dedicated VPC"),
    ("security-group", "Restrictive security group; requires a dedicated VPC"),
    ("subnet", "Private subnet; requires a dedicated VPC"),
    ("internet-gateway", "Detached internet gateway; standalone only"),
    ("network-acl", "Unassociated custom network ACL; requires a dedicated VPC"),
    ("route-table", "Unassociated custom route table; requires a dedicated VPC"),
)
