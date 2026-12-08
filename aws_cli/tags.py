"""Ownership and user tag validation."""

PROTECTED = frozenset({"team", "managed-by", "created-by", "run-id", "aws-resource-base"})


def parse_changes(values: list[str], removals: list[str]) -> dict[str, str | None]:
    """Parse user tag changes without allowing ownership tag changes."""
    changes: dict[str, str | None] = {}
    for value in values:
        key, separator, tag_value = value.partition("=")
        if not separator or not key or not tag_value:
            raise ValueError("Tags must use nonempty KEY=VALUE.")
        if key in changes:
            raise ValueError("Duplicate tag key.")
        changes[key] = tag_value
    for key in removals:
        if not key or key in changes:
            raise ValueError("Empty or duplicate tag key.")
        changes[key] = None
    if any(key.lower() in PROTECTED or key.lower().startswith("aws:") for key in changes):
        raise ValueError("Protected tags cannot be changed.")
    if not changes:
        raise ValueError("Specify at least one tag change.")
    return changes
