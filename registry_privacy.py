"""Registry privacy grammar shared by the dependency tools."""
from functools import lru_cache
import re

_SCOPE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.~-]{0,213}")


@lru_cache(maxsize=16)
def normalize_private_scopes(raw: str) -> frozenset[str]:
    """Accept comma- or whitespace-separated names, preserving explicit @ scope semantics."""
    if not raw.strip():
        return frozenset()
    scopes = set()
    for segment in raw.split(","):
        tokens = segment.split()
        if not tokens:
            raise ValueError("Invalid host private scope configuration")
        for token in tokens:
            name = token.removeprefix("@")
            if not _SCOPE_NAME.fullmatch(name):
                raise ValueError("Invalid host private scope configuration")
            name = name.lower()
            scopes.add("@" + name)
            if not token.startswith("@"):
                scopes.add(name)
    return frozenset(scopes)


def private_package(package: str, private_scopes: str) -> bool:
    try:
        return package.partition("/")[0].lower() in normalize_private_scopes(private_scopes)
    except ValueError:
        return True


def standalone_audit_block_reason(host_environment, runtime_environment=None) -> str:
    """The standalone helper cannot enforce a guarded native audit route.

    A supplied command environment may add restrictions, but cannot erase the
    host's policy. The MCP worker owns its separate admitted native Runner.
    """
    environments = (host_environment,) if runtime_environment is None else (host_environment, runtime_environment)
    has_private_scopes = False
    for environment in environments:
        for key in ("DEPLOOM_DRAFT_PRIVATE_SCOPES", "DEPLOOM_MCP_PRIVATE_SCOPES"):
            try:
                has_private_scopes = bool(normalize_private_scopes(environment.get(key, ""))) or has_private_scopes
            except (ValueError, TypeError, AttributeError):
                return "INVALID_PRIVATE_SCOPES"
    if any(environment.get(key) == "1" for environment in environments for key in (
        "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE", "DEPLOOM_MCP_DISABLE_EXTERNAL_EVIDENCE",
        "DEPLOOM_MCP_LOCAL_CACHE_ONLY", "DEPLOOM_MCP_RECORDS_MIRROR_ONLY",
    )):
        return "NETWORK_POLICY_REQUIRES_GUARDED_AUDIT"
    return "PRIVATE_SCOPE_POLICY_REQUIRES_GUARDED_AUDIT" if has_private_scopes else ""
