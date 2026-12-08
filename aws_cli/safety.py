"""Account guard for future resource mutations."""

EXPECTED_ACCOUNT = "325880643273"


class AccountError(ValueError):
    """The caller is not in the allowed account."""


def require_allowed_account(identity: dict) -> None:
    """Reject missing or unexpected account identifiers."""
    if identity.get("Account") != EXPECTED_ACCOUNT:
        raise AccountError(f"Mutation refused: caller account must be {EXPECTED_ACCOUNT}.")
