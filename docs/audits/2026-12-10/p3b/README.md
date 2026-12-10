# P3-B: Core transport extraction

## Status and source identity

- Baseline: `209c5026c3b029a84677104756659ce985ac341b`.
- Mechanical extraction: `84d9503` (no intentional behavior change).
- Contract tests and documentation: `e271db1`.
- Local source checks: **127 passed, zero failures/errors/skips** on native
  Linux x86_64, CPython 3.12.16. The same 122 pre-existing cases passed before
  and after extraction. Five new cases cover the extracted resource and trust
  boundaries through `LiveDataClient`.
- Local wheel: **PASS**, installed outside checkout with isolated Python.
  Seven touched/new product modules match source, wheel entries and installed
  files byte-for-byte; installed CLI `--help` exits zero.
- Scope: `LOCAL_NONPUBLISHING_CORE_WHEEL_READBACK`. This does not substitute
  for required native CI or a published release readback. The source version
  remains 0.1.23; no new component version or release is claimed here.

The final source receipt identifies the complete Python product-file hashes
and records the clean `e271db1` source. The earlier `extraction.json` was taken
with the uncommitted mechanical extraction on baseline; its exact product
diff is preserved in `mechanical-extraction.json` and commit `84d9503`.

## Reproduction

Use the immutable source commit and its actual declared dependencies. The
local source-test lock selects the same dependency versions as the npm runtime
lock where relevant, with **CPython 3.12 Linux x86_64 wheel bytes** from PyPI.
It is a separate test environment, not a change to the packaged Python 3.13
runtime locks. `source-wheels.json` and `build-wheels.json` pin names, sizes and
SHA-256 values; the hash-required installs were run from the captured local
wheelhouse. Public package-download logs are retained.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r docs/audits/2026-12-10/p3b/source-test-requirements.lock
.venv/bin/python scripts/check_transport_contracts.py . transport-receipt.json
.venv/bin/python -m pip install --require-hashes -r docs/audits/2026-12-10/p3b/build-requirements.lock
.venv/bin/python -m pip wheel --no-build-isolation --no-deps --wheel-dir dist .
.venv/bin/python -m pip install --no-deps dist/deploom_core-0.1.23-py3-none-any.whl
```

Run the saved `verify_wheel.py` under `python -I`, passing the wheel path,
source checkout path and output receipt. The recorded wheel identity is in
`wheel-readback.json`; repeat builds can carry different ZIP timestamps.

The JSON envelopes for the mechanical diff and first setup log retain their
verbatim UTF-8 content and original-byte hashes without treating raw patch
context whitespace as source formatting.

## Original setup failures

`install.json` preserves the first attempt to use the packaged CPython 3.13
runtime hashes on the source-test CPython 3.12 interpreter. Pip correctly
refused the different charset-normalizer wheel. The runtime lock was kept
unchanged. A distinct source-test lock was then prepared from PyPI wheels.

`source-install.txt` preserves a second setup refusal because the hand-selected
source dependency closure omitted python-dateutil's `tzdata` dependency.
The declared `tzdata==2026.6` package was added to the source-test lock; the
successful hash-required install is `source-install-attempt2.txt`.
Neither setup failure is counted as a product test result or a native runtime
qualification.

## Durability and limits

All text receipts, original logs, locks and the source diff are versioned in
this directory. `evidence-manifest.json` binds their byte sizes and SHA-256
values. Their retention is the repository's Git history; there is no Actions
artifact expiry on these copies. Wheels are identified by their hashes; this
directory does not republish third-party distributions or a product release.
Native CI runs and final release/published readback are recorded by the parent
P1/P2/P3 integration task.

This task makes a maintainability claim only. Test duration is not a performance
benchmark; no speedup is attributed to the extraction.

## Результат

Политика адресов и переходов, идентичность кэша, ограничение загрузки и
освобождение сетевого ответа получили отдельные обязанности. Прежние
интерфейсы и причины отказа сохранены. До и после перемещения прошли 122
одинаковых проверки; после добавления пяти проверок границ — 127 из 127.
Локальная установка wheel вне checkout подтверждена отдельно. Релизная
матрица и опубликованная поставка должны пройти обычные независимые gates.
