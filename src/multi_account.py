"""Load and validate the small account-alias configuration used by scans."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any


ACCOUNT_ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
ACCOUNT_ID = re.compile(r"^\d{12}$")


class MultiAccountConfigError(ValueError):
    """Raised when a multi-account config file is invalid or unreadable."""


def load_multi_account_config(path: str | Path) -> tuple[tuple[str, str], ...]:
    """Load an `accounts:` mapping from JSON or the generated flat YAML format."""
    config_path = Path(path)
    try:
        content = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise MultiAccountConfigError(f"Could not read multi-account config {config_path}: {exc}") from exc

    try:
        stripped = content.lstrip()
        config = json.loads(content) if stripped.startswith("{") else _parse_accounts_yaml(content)
    except (json.JSONDecodeError, ValueError) as exc:
        raise MultiAccountConfigError(f"Invalid multi-account config {config_path}: {exc}") from exc
    return _validate_accounts(config)


def _parse_accounts_yaml(content: str) -> dict[str, dict[str, str]]:
    accounts: dict[str, str] = {}
    in_accounts = False
    for line_number, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line == "---":
            continue
        if not raw_line[:1].isspace():
            if line != "accounts:" or in_accounts:
                raise ValueError(f"expected a single top-level 'accounts:' key at line {line_number}")
            in_accounts = True
            continue
        if not in_accounts:
            raise ValueError(f"account entry appears before 'accounts:' at line {line_number}")
        match = re.fullmatch(
            r"""([A-Za-z0-9][A-Za-z0-9_-]{0,63}):\s*(['\"]?)(\d{12})\2\s*(?:#.*)?""",
            line,
        )
        if not match:
            raise ValueError(f"invalid account alias or 12-digit account ID at line {line_number}")
        alias, _, account_id = match.groups()
        if alias in accounts:
            raise ValueError(f"duplicate account alias {alias!r} at line {line_number}")
        accounts[alias] = account_id
    return {"accounts": accounts}


def _validate_accounts(config: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(config, Mapping):
        raise MultiAccountConfigError("Multi-account config must be an object with an 'accounts' mapping.")
    accounts = config.get("accounts")
    if not isinstance(accounts, Mapping) or not accounts:
        raise MultiAccountConfigError("Multi-account config requires a non-empty 'accounts' mapping.")

    validated = []
    for alias, value in accounts.items():
        if not isinstance(alias, str) or not ACCOUNT_ALIAS.fullmatch(alias):
            raise MultiAccountConfigError(f"Invalid account alias {alias!r}; use letters, digits, '_' or '-'.")
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise MultiAccountConfigError(f"Account {alias!r} must map to a 12-digit AWS account ID.")
        account_id = str(value)
        if not ACCOUNT_ID.fullmatch(account_id):
            raise MultiAccountConfigError(f"Account {alias!r} must map to a 12-digit AWS account ID.")
        validated.append((alias, account_id))
    return tuple(validated)
