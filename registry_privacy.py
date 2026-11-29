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
