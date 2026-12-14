"""Plans and validates the managed Route 53 resource bundles."""

import uuid

from .models import CreateSpec

KINDS = {"route53-hosted-zone", "route53-health-check", "route53-resolver-endpoint"}
PARENT_KINDS = {"route53-hosted-zone", "route53-resolver-endpoint"}
SECURITY_GROUP_KIND = "route53-resolver-security-group"


def plan_for(kind: str) -> list[CreateSpec]:
    if kind == "route53-hosted-zone":
        vpc = CreateSpec(str(uuid.uuid4()), "vpc")
        parent = CreateSpec(str(uuid.uuid4()), kind, (vpc.key,))
        return [vpc, parent]
    if kind == "route53-health-check":
        return [CreateSpec(str(uuid.uuid4()), kind)]
    if kind == "route53-resolver-endpoint":
        vpc = CreateSpec(str(uuid.uuid4()), "vpc")
        subnet_a = CreateSpec(str(uuid.uuid4()), "subnet", (vpc.key,))
        subnet_b = CreateSpec(str(uuid.uuid4()), "subnet", (vpc.key,))
        group = CreateSpec(str(uuid.uuid4()), SECURITY_GROUP_KIND, (vpc.key,))
        parent = CreateSpec(str(uuid.uuid4()), kind,
                            (vpc.key, subnet_a.key, subnet_b.key, group.key))
        return [vpc, subnet_a, subnet_b, group, parent]
    raise ValueError(f"Unknown Route 53 resource type: {kind}")


def validate_config(kind: str, config: dict) -> dict:
    from .handlers.route53 import validate_health_check, validate_resolver, _dns_name

    if kind == "route53-hosted-zone":
        if not isinstance(config, dict) or set(config) != {"zone_name"}:
            raise ValueError("A private hosted zone requires an operator-supplied domain name.")
        return {"zone_name": _dns_name(config["zone_name"])}
    if kind == "route53-health-check":
        validate_health_check(config)
        return {"endpoint": config["endpoint"], "type": config["type"], "port": config["port"]}
    if kind == "route53-resolver-endpoint":
        return validate_resolver(config)
    raise ValueError(f"Unknown Route 53 resource type: {kind}")
