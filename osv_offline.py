"""Read a pinned npm OSV snapshot without sending dependency names to a service."""
import hashlib
import json
import os
import re
import sqlite3
import time
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from threading import Lock

from semantic_version import Version


# An intact assessment or an unreadable edition must not be replaced by an empty registry answer.
NO_REGISTRY_FALLBACK = frozenset({"", "SNAPSHOT_INTEGRITY_UNCONFIRMED", "SNAPSHOT_READ_ERROR"})


@lru_cache(maxsize=8)
def _run_manifest(base, run_id):
    # A running plan uses one edition even if another client refreshes the pointer.
    return json.loads((base / "active.json").read_bytes())


@dataclass
class Edition:
    connection: sqlite3.Connection | None = None
    digest: str = ""
    published: int = 0
    error: str = ""
    _records: OrderedDict = field(default_factory=OrderedDict, init=False, repr=False, compare=False)
    _records_lock: Lock = field(default_factory=Lock, init=False, repr=False, compare=False)

    def _read_records(self, package):
        with self._records_lock:
            connection = self.connection
            # SQLite also checks that the handle is open on a cached read.
            _ = connection.in_transaction
            key = connection, package
            if key in self._records:
                self._records.move_to_end(key)
                return self._records[key]
            rows = connection.execute(
                "SELECT id,severity,versions,ranges FROM advisory WHERE name=?", (package,))
            records = []
            weight = 0
            for identifier, severity, exact, ranges in rows:
                records.append((identifier, severity, json.loads(exact), json.loads(ranges)))
                weight += len(str(identifier)) + len(str(severity)) + len(exact) + len(ranges)
            if any(not isinstance(identifier, str) or not identifier or not isinstance(exact, list)
                   or not all(isinstance(version, str) for version in exact)
                   or not isinstance(ranges, list) for identifier, _, exact, ranges in records):
                raise ValueError("invalid advisory row")
            # Large packages remain readable without retaining their decoded data.
            if weight <= 64 * 1024:
                self._records[key] = records
                if len(self._records) > 32:
                    self._records.popitem(last=False)
            return records

    def assess_recorded(self, package, versions, private_scopes="", public_names=""):
        """Read exact pairs from this verified image, including for historical replay."""
        if self.error or self.connection is None:
            return {raw: PairAssessment(reason=self.error or "SNAPSHOT_INTEGRITY_UNCONFIRMED")
                    for raw in versions}
        return _assess_connection(self._read_records, package, versions, private_scopes, public_names)

    def info(self):
        if self.error:
            return {"status": "unavailable", "reason": self.error}
        age = time.time() - self.published
        return {"status": "ready" if -300 <= age < 7 * 86400 else "stale",
                "sha256": self.digest,
                "publishedAt": datetime.fromtimestamp(self.published, timezone.utc).isoformat()}


@contextmanager
def open_edition(directory, *, run_id=None):
    """Assess only a private, read-only SQLite image made from the bytes we hashed."""
    base = Path(directory).resolve()
    conn = None
    try:
        try:
            manifest = _run_manifest(base, run_id) if run_id else json.loads((base / "active.json").read_bytes())
        except FileNotFoundError:
            edition = Edition(error="SNAPSHOT_UNAVAILABLE")
        else:
            digest, size, published = manifest["sha256"], manifest["unpacked"], manifest["published"]
            if (type(manifest["schema"]) is not int or manifest["schema"] != 1 or manifest["ecosystem"] != "npm"
                    or not re.fullmatch("[0-9a-f]{64}", digest) or type(size) is not int
                    or not 0 < size <= 256_000_000 or type(published) is not int):
                raise ValueError("invalid edition")
            datetime.fromtimestamp(published, timezone.utc)
            with (base / (digest + ".sqlite")).open("rb") as stream:
                image = stream.read(size + 1)
            if len(image) != size or hashlib.sha256(image).hexdigest() != manifest.get("databaseSha256", digest):
                raise ValueError("snapshot digest mismatch")
            conn = sqlite3.connect(":memory:", check_same_thread=False)
            if not hasattr(conn, "deserialize"):
                raise ValueError("SQLite image verification unsupported")
            conn.deserialize(image)
            del image
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA query_only=ON")
            if conn.execute("SELECT type FROM sqlite_schema WHERE name='advisory'").fetchone() != ("table",):
                raise ValueError("invalid advisory table")
            conn.execute("SELECT name,id,severity,versions,ranges FROM advisory LIMIT 0")
            edition = Edition(conn, digest, published)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, sqlite3.Error, MemoryError):
        edition = Edition(error="SNAPSHOT_INTEGRITY_UNCONFIRMED")
    try:
        yield edition
    finally:
        if conn is not None:
            with edition._records_lock:
                edition._records.clear()
                conn.close()


def snapshot(directory):
    with open_edition(directory, run_id=os.environ.get("DEPLOOM_RUN_ID")) as edition:
        path = Path(directory).resolve() / (edition.digest + ".sqlite") if edition.digest else None
        return path, edition.info()


def parse(value):
    return Version(str(Version(value)).split("+", 1)[0])


def is_exact_version(value):
    try:
        return str(Version(value)) == value
    except (ValueError, TypeError):
        return False


def matches(version, exact, ranges, *, raw_version=None):
    spelling = raw_version if raw_version is not None else str(version)
    if spelling in exact:
        return True
    # Version lists can identify a concrete build; equal semver precedence
    # alone cannot establish whether another build has the same findings.
    uncertain = any(isinstance(other, str) and other.partition("+")[0] == spelling.partition("+")[0]
                    for other in exact)
    for kind, events in ranges:
        if kind not in {"SEMVER", "ECOSYSTEM"}:
            uncertain = True
            continue
        active = False
        previous = None
        try:
            if not events or "introduced" not in events[0]:
                raise ValueError()
            for event in events:
                ((action, raw),) = event.items()
                bound = None if (action, raw) == ("introduced", "0") else parse(raw)
                if (action not in {"introduced", "fixed", "last_affected", "limit"}
                        or (previous is not None and (bound is None or bound < previous))):
                    raise ValueError()
                previous = bound
                if bound is None or version > bound or (version == bound and action != "last_affected"):
                    active = action == "introduced"
            if active:
                return True
        except (TypeError, ValueError, AttributeError):
            uncertain = True
    if uncertain or (not exact and not ranges):
        raise ValueError("unsupported OSV range")
    return False


_SEVERITY_RANK = {"": 0, "low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4}


@dataclass
class PairAssessment:
    # A matching advisory remains a finding even when the snapshot cannot rate it.
    findings: dict[str, str] = field(default_factory=dict)
    reason: str = ""

    def entries(self):
        return [{"id": identifier, "database_specific": {"severity": severity}}
                for identifier, severity in self.findings.items()]


def _names(value):
    return {item.strip() for item in value.split(",") if item.strip()}


@lru_cache(maxsize=16)
def normalize_private_scopes(raw):
    if not raw.strip():
        return frozenset()
    scopes = set()
    for item in raw.split(","):
        scope = item.strip()
        name = scope.removeprefix("@")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.~-]{0,213}", name):
            raise ValueError("Invalid host private scope configuration")
        scopes.add("@" + name.lower())
        if not scope.startswith("@"):
            scopes.add(name.lower())
    return frozenset(scopes)


def private_package(package, private_scopes):
    try:
        return package.partition("/")[0].lower() in normalize_private_scopes(private_scopes)
    except ValueError:
        return True


def assess(directory, package, versions, private_scopes="", public_names="", *, edition=None):
    """Return separate evidence and the first blocking reason for each exact pair."""
    if edition is None:
        with open_edition(directory, run_id=os.environ.get("DEPLOOM_RUN_ID")) as opened:
            return assess(directory, package, versions, private_scopes, public_names, edition=opened)
    reason = edition.error or ("SNAPSHOT_STALE" if edition.info()["status"] == "stale" else "")
    if reason:
        return {raw: PairAssessment(reason=reason) for raw in versions}
    return edition.assess_recorded(package, versions, private_scopes, public_names)


def assess_database(db, package, versions, private_scopes="", public_names=""):
    """Replay the specified local edition; freshness is the historical caller's decision."""
    with open_edition(db.parent) as edition:
        if edition.error or db.name != edition.digest + ".sqlite":
            return {raw: PairAssessment(reason=edition.error or "SNAPSHOT_INTEGRITY_UNCONFIRMED") for raw in versions}
        return edition.assess_recorded(package, versions, private_scopes, public_names)


def _assess_connection(read_records, package, versions, private_scopes, public_names):
    def unknown(code):
        return {raw: PairAssessment(reason=code) for raw in versions}

    if private_package(package, private_scopes):
        return unknown("PRIVATE_SCOPE_EXCLUDED")
    try:
        records = read_records(package)
    except (OSError, sqlite3.Error, TypeError, ValueError):
        return unknown("SNAPSHOT_READ_ERROR")

    if not records and package not in _names(public_names):
        return unknown("PUBLIC_PACKAGE_UNCONFIRMED")
    result = {}
    for raw in versions:
        item = result[raw] = PairAssessment()
        try:
            version = parse(raw)
        except (ValueError, TypeError):
            item.reason = "INVALID_EXACT_VERSION"
            continue
        for identifier, severity, exact, ranges in records:
            try:
                affected = matches(version, exact, ranges, raw_version=raw)
            except (ValueError, TypeError, AttributeError):
                if not item.reason:
                    item.reason = "UNSUPPORTED_OSV_RANGE"
                continue
            if affected:
                rank = str(severity).lower()
                if rank not in _SEVERITY_RANK:
                    rank = ""
                previous = item.findings.get(identifier, "")
                item.findings[identifier] = max((previous, rank), key=_SEVERITY_RANK.get)
        if "" in item.findings.values():
            item.reason = "MISSING_SEVERITY"
    return result


def supplement(assessment, registry_record):
    """Keep every positive OSV observation; only a matching ID can fill in its severity."""
    known_ids = {identifier.upper(): identifier for identifier in assessment.findings}
    registry_groups = {}
    for advisory in registry_record.advisories:
        registry_groups.setdefault(advisory.identifier, []).append(advisory)
    # Repeated ranges can carry the GHSA URL on only one of several rows.
    # A CVE identifier and its GHSA URL can both be present in the OSV snapshot.
    groups = {}
    for local_id, advisories in registry_groups.items():
        canonicals = {advisory.canonical_id for advisory in advisories if advisory.canonical_id}
        ghsas = {identifier for identifier in canonicals if identifier.startswith("GHSA-")}
        if len(ghsas) > 1 or (local_id.upper().startswith("GHSA-") and ghsas and local_id.upper() not in ghsas):
            raise ValueError("conflicting registry advisory identifiers")
        if ghsas:
            identifier = next(iter(ghsas))
        elif canonicals:
            identifier = min(canonicals)
        elif local_id in assessment.findings and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+", local_id):
            identifier = local_id
        else:
            identifier = "registry:" + local_id
        aliases, ranks = groups.setdefault(identifier, (set(), []))
        if not local_id.isdecimal() and local_id.upper() in known_ids:
            aliases.add(known_ids[local_id.upper()])
        if identifier.upper() in known_ids:
            aliases.add(known_ids[identifier.upper()])
        ranks.extend(advisory.severity for advisory in advisories)

    merged = dict(assessment.findings)
    for identifier, (aliases, ranks) in groups.items():
        for alias in aliases:
            ranks.append(merged.pop(alias, ""))
        merged[identifier] = max(ranks, key=_SEVERITY_RANK.get)
    return PairAssessment(merged, "MISSING_SEVERITY" if "" in merged.values() else "")


def query(directory, package, versions, private_scopes="", public_names=""):
    """Compatibility surface for callers that consume only complete results."""
    assessed = assess(directory, package, versions, private_scopes, public_names)
    result = {version: item.entries() for version, item in assessed.items() if not item.reason}
    if assessed and not result:
        codes = sorted({item.reason for item in assessed.values()})
        raise ValueError("offline OSV: " + ", ".join(code.lower() for code in codes))
    return result
