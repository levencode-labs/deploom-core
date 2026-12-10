"""Deadline/size bounded response reads and nonblocking socket teardown.

The caller owns closing the response. A size refusal is not cacheable absence.
The supervisor and deadline exception are supplied by the existing planner so
the transport helper does not depend on the planner's implementation.
"""
from __future__ import annotations

from typing import List


class _ResponseSizeExceeded(ValueError):
    """A caller's byte budget is not reusable evidence of artifact absence."""


def read_deadline_bounded(response, deadline, *, supervise, deadline_error) -> bytes:
    """Read a response body fully, aborting as soon as the remaining budget
    is exhausted (T4). requests' read timeout is not an absolute bound on
    total transfer time (a slow trickle can extend a request), and
    iter_content with a large chunk buffers partial reads until the chunk
    fills or EOF — so the whole body read runs under the supervisor, which
    is the absolute cutoff for both slow-dripping bodies and headers. The
    body itself is read in fast multi-KiB chunks: a per-byte loop was the
    measured CPU cost (~0.46s per MiB even without the network) on the
    multi-MB registry JSONs of real projects (R11).
    """
    if deadline is None:
        return response.content

    def _read_all() -> bytes:
        chunks: List[bytes] = []
        for chunk in response.iter_content(chunk_size=65536):
            if chunk:
                chunks.append(chunk)
        return b"".join(chunks)

    try:
        return supervise("network-read", deadline, _read_all)
    except deadline_error:
        # The daemon read-worker may still be slurping the body after the
        # supervisor aborted. Abort the underlying socket NOW so the peer's
        # dribbling handler unblocks immediately. The BufferedReader
        # (raw._fp.fp) must NOT be closed directly: the worker's blocked
        # read() holds its lock for the whole natural transfer, so
        # .close() would block here for the same duration. Closing the
        # SocketIO (fp.raw) drops the socket without waiting on the reader.
        raw = getattr(response, "raw", None)
        if raw is not None:
            try:
                fp = getattr(raw, "_fp", None)
                if fp is not None:
                    nested = getattr(fp, "fp", None)
                    if nested is not None:
                        socketio = getattr(nested, "raw", None)
                        if socketio is not None and hasattr(socketio, "close"):
                            socketio.close()
                        else:
                            nested.close()
                    else:
                        fp.close()
            except Exception:  # noqa: BLE001 - best effort teardown
                pass
        raise


def read_bounded_max(response, max_bytes: int, deadline) -> bytes:
    """Read a binary body byte-by-byte under the run deadline, enforcing
    the caller's size limit incrementally."""
    if deadline is None:
        chunks: List[bytes] = []
        total = 0
        for chunk in response.iter_content(chunk_size=64 * 1024):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise _ResponseSizeExceeded(f"response exceeded {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    chunks: List[bytes] = []
    total = 0
    for chunk in response.iter_content(chunk_size=1):
        deadline.check_with_reserve("network-read")
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise _ResponseSizeExceeded(f"response exceeded {max_bytes} bytes")
        chunks.append(chunk)
    deadline.check_with_reserve("network-read")
    return b"".join(chunks)
