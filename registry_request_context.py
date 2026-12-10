"""Transport context for planning metadata; credentials never enter disk entries."""
from __future__ import annotations
import hashlib
import json
from urllib.parse import urlsplit
import requests


def _credential_fingerprint(headers):
    credentials = [headers.get(name) for name in ("Authorization", "Proxy-Authorization", "Cookie")]
    return hashlib.sha256(json.dumps(credentials).encode()).hexdigest()


ANONYMOUS_REQUEST_CREDENTIALS = _credential_fingerprint({})


def request_credentials(request, method):
    """Identify credentials on a dispatched route without retaining their values."""
    if not isinstance(request, requests.PreparedRequest) or request.method != method:
        return None
    return _credential_fingerprint(request.headers)


def request_context(session, url: str, tool_version: str = "", *, allow_redirects: bool = True) -> tuple[str | None, bool]:
    # Arbitrary auth hooks may sign/mutate a request. Do not invoke them merely
    # to key a cache, or reuse metadata obtained under their previous state.
    auth = getattr(session, "auth", None)
    if (auth is not None and not isinstance(auth, tuple)) or getattr(session, "cert", None) or getattr(session, "verify", True) is not True or any(getattr(session, "hooks", {}).values()):
        return None, False
    if not isinstance(session, requests.Session) or any(type(adapter) is not requests.adapters.HTTPAdapter for adapter in session.adapters.values()):
        return None, False
    try:
        prepared = session.prepare_request(requests.Request("GET", url))
        settings = session.merge_environment_settings(url, {}, True, None, None)
        headers = {str(k).lower(): str(v) for k, v in prepared.headers.items()}
        parts = urlsplit(url)
        cookies = [(c.domain, c.path, c.name, c.value, c.secure, c.expires) for c in session.cookies]
        payload = {"url": prepared.url, "headers": headers, "cookies": cookies, "transport": settings, "redirects": session.max_redirects, "tool": tool_version}
        # Earlier entries may have followed redirects or come from a private response.
        payload["cachePolicy"] = "public-response-v4"
        payload["allowRedirects"] = allow_redirects
        key = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    except Exception:
        # A cache-key failure must never become a registry/network failure.
        return None, False
    # Authenticated/cookie/environment-dependent requests retain per-context
    # in-memory dedup, but never persist or consume cross-process metadata.
    durable = not (headers.get("authorization") or cookies or headers.get("cookie")
                   or parts.username or parts.password or session.trust_env or session.params
                   or settings.get("proxies") or set(headers) - {key.lower() for key in requests.utils.default_headers()})
    return key, durable


def byte_download_cache_key(url, *, allow_redirects, registry=None, context=None):
    """Preserve byte provenance across redirect policies and registry principals.

    A missing context disables registry reuse in the caller. The size limit is
    checked on every cache hit, allowing larger callers to reuse complete
    bytes without giving a smaller caller more data than its budget permits.
    """
    if registry is not None:
        return (url, "registry-only", registry, allow_redirects, context)
    return url if allow_redirects else (url, "no-redirect")
