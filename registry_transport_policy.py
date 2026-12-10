"""Pure URL admission and bounded redirect policy for registry transport.

Lockfile validation, artifact probes and full downloads share this policy.
No function in this module contacts a network endpoint.
"""
from __future__ import annotations

import os
import re
from urllib.parse import unquote, urljoin, urlparse, urlsplit


REGISTRY_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
REGISTRY_REDIRECT_REQUEST_LIMIT = 6


def redirect_destination(url, location):
    """Resolve one Location; the caller must admit the result before GET."""
    return urljoin(url, location) if location else ""


def _decoded_segments(path: str) -> list[str] | None:
    """Reject URL paths whose HTTP normalization can escape a registry prefix.

    Reject dot-segments at *any* finite percent-decoding depth, encoded path
    separators, invalid percent escapes, backslashes, controls and double
    slashes. The exact raw URL remains the URL used by the unchanged requests
    client; this only rules out unsafe aliases before the allowlist comparison.
    """
    if not isinstance(path, str) or not path.startswith("/") or "\\" in path:
        return None
    if path == "/":
        return []
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        return None
    if "//" in path:
        return None
    result: list[str] = []
    for segment in path[1:].split("/"):
        if not segment:
            return None
        decoded = segment
        for _ in range(8):
            # A percent sequence that is not a full escape is ambiguous.
            if re.search(r"%(?![0-9A-Fa-f]{2})", decoded):
                return None
            updated = unquote(decoded, encoding="utf-8", errors="strict")
            if updated == decoded:
                break
            decoded = updated
        if any(ch in decoded for ch in ("/", "\\", "%")):
            return None
        if decoded in (".", "..") or any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded):
            return None
        result.append(decoded)
    return result


def safe_registry_artifact_url(registry: str, artifact: str) -> bool:
    """Strict same-origin, same-path policy; no redirect or network I/O.

    Signed/query-bearing tarballs require an explicit future policy rather than
    leaking bearer credentials or silently following redirects. Invalid URLs
    and malformed ports fail closed instead of throwing during a Draft run.
    """
    if not isinstance(artifact, str) or not isinstance(registry, str):
        return False
    if (not artifact or not registry or artifact != artifact.strip()
        or registry != registry.strip() or any(ord(c) < 32 or ord(c) == 127 for c in artifact + registry)):
        return False
    try:
        base, url = urlsplit(registry), urlsplit(artifact)
        if base.scheme.lower() not in ("http", "https") or url.scheme.lower() not in ("http", "https"):
            return False
        # urlsplit removes userinfo when reporting hostname; reject it outright
        # on artifact URLs. Configured registry may carry auth separately.
        if "@" in url.netloc or not base.hostname or not url.hostname:
            return False
        if not (1 <= (base.port if base.port is not None else (443 if base.scheme == "https" else 80)) <= 65535):
            return False
        if not (1 <= (url.port if url.port is not None else (443 if url.scheme == "https" else 80)) <= 65535):
            return False
        if "?" in artifact or "#" in artifact or "?" in registry or "#" in registry:
            return False
        origin = lambda p: (p.scheme.lower(), p.hostname.lower(),
                            p.port if p.port is not None else (443 if p.scheme.lower() == "https" else 80))
        if origin(base) != origin(url):
            return False
        # A trailing slash is common for the configured Nexus endpoint.
        base_path = base.path.rstrip("/") or "/"
        artifact_path = url.path or "/"
        if _decoded_segments(base_path) is None or _decoded_segments(artifact_path) is None:
            return False
        return (artifact_path == base_path or base_path == "/" or
                artifact_path.startswith(base_path + "/"))
    except (ValueError, UnicodeError):
        return False


def github_authorization(url, hosts):
    """A GitHub token belongs only to an exact HTTPS GitHub origin."""
    try:
        parsed = urlparse(url)
        if (parsed.scheme != "https" or parsed.hostname not in hosts
                or parsed.port not in (None, 443) or parsed.username is not None
                or parsed.password is not None or any(ord(char) < 33 or ord(char) == 127 for char in url)):
            return {}
    except (TypeError, ValueError):
        return {}
    token = os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")
    return {"Authorization": f"Bearer {token}"} if token else {}
