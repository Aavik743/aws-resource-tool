"""Resource catalog and evidence-based handler readiness."""

from .handlers.cloudformation import CloudFormationHandler
from .handlers.asg import AutoScalingGroupHandler, LaunchTemplateHandler
from .handlers.apigw_rest import RestApiHandler
from .handlers.dynamodb import DynamoDBHandler
from .handlers.elb_v2 import ApplicationLoadBalancerHandler, NetworkLoadBalancerHandler
from .handlers.elb_v2_target_group import TargetGroupHandler
from .handlers.elb_classic import ClassicLoadBalancerHandler
from .handlers.ecr import ECRHandler
from .handlers.ecs import ECSClusterHandler, ECSTaskDefinitionHandler, ECSServiceHandler
from .handlers.eks import EKSClusterHandler
from .handlers.eip import ElasticIPHandler
from .handlers.ec2_volume import VolumeHandler
from .handlers.ec2_instance import InstanceHandler
from .handlers.iam_policy import IAMPolicyHandler
from .handlers.lambda_function import LambdaExecutionRoleHandler, LambdaHandler
from .handlers.nat_gateway import NatGatewayHandler
from .handlers.public_network import PublicInternetGatewayHandler, PublicRouteTableHandler
from .handlers.rds import (
    DBAutomatedBackupHandler,
    DBInstanceHandler,
    DBSnapshotHandler,
    DBSubnetGroupHandler,
)
from .handlers.route53 import (
    HealthCheckHandler,
    HostedZoneHandler,
    ResolverEndpointHandler,
    ResolverSecurityGroupHandler,
)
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
                                "ecs-cluster": ECSClusterHandler(),
                                "ecs-task-definition": ECSTaskDefinitionHandler(),
                                "ecs-service": ECSServiceHandler(),
                                "eks-cluster": EKSClusterHandler(),
                                "asg": AutoScalingGroupHandler(),
                                "asg-launch-template": LaunchTemplateHandler(),
                                "apigw-rest": RestApiHandler(),
                                "dynamodb": DynamoDBHandler(), "ecr": ECRHandler(),
                                "elb-v2": ApplicationLoadBalancerHandler(),
                                "elb-classic": ClassicLoadBalancerHandler(),
                                "elb-v2-network-handler": NetworkLoadBalancerHandler(),
                                "elb-v2-target-group": TargetGroupHandler(),
                                "s3": S3Handler(), "sqs": SQSHandler(), "sns": SNSHandler(),
                                "iam-policy": IAMPolicyHandler(),
                                "lambda": LambdaHandler(),
                                "lambda-execution-role": LambdaExecutionRoleHandler(),
                                "vpc": VPCHandler(), "security-group": SecurityGroupHandler(),
                                "dhcp-options": DhcpOptionsHandler(),
                                "eip": ElasticIPHandler(),
                                "ec2-volume": VolumeHandler(),
                                "ec2-instance": InstanceHandler(),
                                "route53-hosted-zone": HostedZoneHandler(),
                                "route53-health-check": HealthCheckHandler(),
                                "route53-resolver-endpoint": ResolverEndpointHandler(),
                                "route53-resolver-security-group": ResolverSecurityGroupHandler(),
                                "rds-db-instance": DBInstanceHandler(),
                                "rds-db-snapshot": DBSnapshotHandler(),
                                "rds-db-subnet-group": DBSubnetGroupHandler(),
                                "rds-db-automated-backup": DBAutomatedBackupHandler(),
                                "nat-gateway": NatGatewayHandler(),
                                "public-internet-gateway": PublicInternetGatewayHandler(),
                                "public-route-table": PublicRouteTableHandler(),
                                "subnet": SubnetHandler(),
                                "internet-gateway": InternetGatewayHandler(),
                                "network-acl": NetworkAclHandler(),
                                "route-table": RouteTableHandler()}
READINESS = {"cloudformation": "mock-tested", "dynamodb": "mock-tested",
             "ecr": "mock-tested", "s3": "mock-tested", "sqs": "mock-tested", "sns": "mock-tested",
             "apigw-rest": "mock-tested", "elb-v2": "mock-tested", "elb-classic": "mock-tested",
             "iam-policy": "mock-tested", "vpc": "mock-tested",
             "security-group": "mock-tested", "subnet": "mock-tested",
             "internet-gateway": "mock-tested", "network-acl": "mock-tested",
             "route-table": "mock-tested", "dhcp-options": "mock-tested",
             "eip": "mock-tested", "nat-gateway": "mock-tested",
             "ec2-volume": "mock-tested", "ec2-instance": "mock-tested",
             "asg": "mock-tested",
             "ecs-cluster": "mock-tested", "ecs-task-definition": "mock-tested", "ecs-service": "mock-tested",
             "route53-hosted-zone": "mock-tested", "route53-health-check": "mock-tested",
             "route53-resolver-endpoint": "mock-tested",
             "rds-db-instance": "mock-tested", "rds-db-snapshot": "mock-tested",
             "lambda": "mock-tested", "eks-cluster": "mock-tested"}

BLOCKED = {
    "apigw-http": "Identity, tagging and deletion verification are not implemented.",
    "ecs": "Use the exact ecs-cluster, ecs-task-definition, or ecs-service resource key.",
    "eks": "Use the exact eks-cluster resource key.",
    "route53": "Use route53-hosted-zone, route53-health-check, or route53-resolver-endpoint.",
    "route53-resolver": "Only the inbound route53-resolver-endpoint is supported.",
    "rds": "Use the exact rds-db-instance or rds-db-snapshot resource key.",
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
    ("ec2-instance", "EC2 instance; private managed bundle"),
    ("ec2-volume", "Standalone encrypted 1 GiB gp3 EBS volume; storage charges apply"),
    ("elb-classic", "Internal Classic Load Balancer; best-effort name-based ownership and deletion"),
    ("elb-v2", "Internal ALB or NLB; best-effort ownership and deletion"),
    ("efs", "EFS file system"),
    ("beanstalk", "Elastic Beanstalk application"),
    ("ecr", "ECR repository"),
    ("ecs-cluster", "ECS cluster only; no tasks; best-effort generation and deletion checks"),
    ("ecs-task-definition", "ECS task definition; requires approved image and scoped roles"),
    ("ecs-service", "ECS service; dedicated private networking; desired count zero"),
    ("eks-cluster", "EKS control plane; costly; dedicated networking and cluster role required"),
    ("lambda", "Lambda Hello World function with a dedicated IAM role"),
    ("rds-db-instance", "Private RDS DB instance and dedicated network; costly"),
    ("rds-db-snapshot", "Snapshot of a tracked DB instance; storage charges apply"),
    ("redshift", "Redshift Serverless; costly"),
    ("route53-hosted-zone", "Private hosted zone; dedicated VPC child; recurring charges apply"),
    ("route53-health-check", "Public endpoint health check; requires operator-supplied endpoint"),
    ("route53-resolver-endpoint", "Inbound Resolver endpoint; two private subnets and source CIDRs; costly"),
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
    ("eip", "Elastic IP address; charges apply"),
    ("nat-gateway", "Public NAT gateway; requires a public subnet and EIP; costly"),
)
