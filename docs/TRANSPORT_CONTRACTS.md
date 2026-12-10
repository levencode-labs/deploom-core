# Core transport boundaries

## Responsibilities

`LiveDataClient` remains the planner's transport facade. The following modules
own the reviewed transport rules; no module adds a network source or changes a
caller's permission to contact one.

| Module | Responsibility |
| --- | --- |
| `registry_transport_policy.py` | Pure registry origin/path admission, redirect statuses and request limit, and exact GitHub token origins. Lockfile validation, range probes, and byte downloads use the same policy. |
| `registry_request_context.py` | Request/principal fingerprints and byte cache identity. Unknown contexts disable registry byte reuse. |
| `transport_download.py` | Byte GET orchestration, bounded same-registry redirects, cache publication and response closure on every exit. |
| `transport_response.py` | Incremental byte budgets, deadline-supervised reads, and socket teardown that does not wait on a blocked buffered reader. |

`registry_candidate_diagnostics` keeps the historical URL-policy import aliases
for callers. Its remaining work is classifying and presenting evidence. The
`LiveDataClient` methods, exception alias, warning callback, and supervision
callback retain their existing entry points.

## Preserved behavior

- Registry artifacts must remain inside the configured origin and path. A
  redirect is checked before the next request, with at most six requests.
- Unrestricted downloads, redirect-disabled downloads, and downloads from
  different registry principals have distinct cache identities. The caller's
  byte budget is checked again on every cache hit.
- A size refusal is not cached as artifact absence. A deadline exception
  propagates and cannot publish partial bytes. Other byte-transfer failures
  retain the existing per-context negative-cache behavior.
- Responses close after success, refusal, HTTP/read failure, or deadline
  interruption. The special supervised JSON/text abort closes the underlying
  socket instead of waiting for the buffered reader's lock.
- Existing registry diagnostics, privacy decisions, request routes, source
  identity, and solver behavior do not change.

This extraction improves separation of responsibilities. It makes no measured
performance claim. P3-A performance acceptance is a separate task.

## Verification

The focused transport suite includes real local HTTP/TLS proxy and registry
tests, existing privacy/cache/redirect tests, and five boundary tests through
the normal `LiveDataClient` methods. Use the same interpreter and dependency
lock for baseline and changed source. Full native CI remains the release gate.

```bash
python scripts/check_transport_contracts.py . transport-receipt.json
```

## Краткое описание

`LiveDataClient` сохраняет прежний интерфейс. Проверка адресов и переходов,
идентичность кэша, ограниченная загрузка и освобождение ответа выделены в
небольшие модули. Валидация lockfile и загрузка артефактов используют общую
политику адресов. Неизвестный контекст запрещает повторное использование
registry-байтов; ограничение размера проверяется при каждом чтении кэша.

Исключения deadline, отрицательный кэш, причины отказа, сетевые маршруты и
правила доступа сохранены. Рефакторингу не приписывается ускорение. Проверки
на Windows, Linux и macOS остаются обязательными перед выпуском.
