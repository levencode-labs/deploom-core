"""Bounded byte download orchestration using the caller's transport context.

LiveDataClient retains its existing callback methods, session and in-memory
cache. This module owns only byte-download control flow; it does not select a
registry, introduce credentials, or change the deadline or cache lifetime.
"""
from __future__ import annotations

from typing import Optional

from registry_request_context import byte_download_cache_key
from registry_transport_policy import (
    REGISTRY_REDIRECT_REQUEST_LIMIT, REGISTRY_REDIRECT_STATUS_CODES,
    redirect_destination,
)
from transport_response import _ResponseSizeExceeded


def fetch_bytes(client, url: str, quiet: bool = True, max_bytes: int = 8 * 1024 * 1024, *,
                allow_redirects: bool = True, reusable: bool = True,
                registry_only: bool = False, deadline_error, warn) -> Optional[bytes]:
    cache_key = byte_download_cache_key(url, allow_redirects=allow_redirects)
    if registry_only:
        if not client.registry_artifact_url_allowed(url):
            return None
        context, _ = client.metadata_request_context()
        reusable = reusable and context is not None
        # A previous unrestricted fetch or another registry principal
        # cannot establish the provenance of these artifact bytes.
        cache_key = byte_download_cache_key(
            url, allow_redirects=allow_redirects, registry=client.registry, context=context,
        )
    if reusable and cache_key in client.bytes_cache:
        cached = client.bytes_cache[cache_key]
        return cached if cached is None or len(cached) <= max_bytes else None
    client.progress(operation="fetch data", step="scan")
    response = None
    try:
        next_url = url
        for _ in range(REGISTRY_REDIRECT_REQUEST_LIMIT):
            if registry_only and not client.registry_artifact_url_allowed(next_url):
                raise ValueError("artifact download left the configured registry")
            response = client._supervised(
                lambda target=next_url: client.session.get(
                    target, timeout=client._budgeted_timeout(), stream=True,
                    **({} if allow_redirects and not registry_only else {"allow_redirects": False}),
                )
            )
            if not registry_only:
                break
            if not client.registry_artifact_url_allowed(response.url):
                raise ValueError("artifact download response left the configured registry")
            if response.status_code not in REGISTRY_REDIRECT_STATUS_CODES or not allow_redirects:
                break
            location = response.headers.get("Location")
            next_url = redirect_destination(next_url, location)
            response.close()
            response = None
        else:
            raise ValueError("artifact download exceeded registry redirect limit")
        if not allow_redirects and 300 <= response.status_code < 400:
            return None
        response.raise_for_status()
        content_length = int(response.headers.get("Content-Length") or 0)
        if content_length and content_length > max_bytes:
            raise _ResponseSizeExceeded(f"response too large: {content_length} bytes")
        # F3: binary bodies (registry tarballs/type evidence) must respect
        # the same absolute deadline as JSON/text: read byte-by-byte with a
        # budget check on every socket read, so a slow trickle cannot hold
        # a full 64KiB chunk open past the deadline.
        data = client._bounded_read_max(response, max_bytes)
        if reusable:
            client.bytes_cache[cache_key] = data
        client._bounded_sleep(client.sleep_sec)
        return data
    except deadline_error:
        raise
    except _ResponseSizeExceeded:
        # A different caller may allow this body. Retain neither a
        # truncated response nor a timeless negative in the shared cache.
        return None
    except Exception as exc:
        if not quiet:
            warn(f"[warn] bytes unavailable {url}: {exc}")
        if reusable:
            client.bytes_cache[cache_key] = None
        return None
    finally:
        if response is not None:
            response.close()
