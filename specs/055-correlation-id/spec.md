# Spec 055: the statement's correlation id on the wire - `X-Correlation-Id`

- **Status**: implemented (a PR after specs/054, stacked on it)
- **Date**: 2026-12-09
- **Author**: hugr lab
- **Asked by**: duckdb-acl spec 204 §5 and tresor-server (its spec 040). The owner decided 2026-12-09: a separate PR
  after #108 (specs/054).

## Summary

specs/054 puts the statement's trace on every call tresor makes for it. The `traceparent` goes to the service; the
correlation id goes only on tresor's own events. The correlation id is the statement's `TRACE '<id>'` (acl spec 069),
or the `x-correlation-id` its client sent to acl's door.

This spec adds it to the protocol as a second optional trace header, `X-Correlation-Id`. tresor sends it when the
value has the protocol's shape. A service can then find a statement's calls in its audit by the client's own id,
without going through acl's audit.

## Design

- **Protocol** (`protocol.md`, Tracing):
  - A client MAY send `X-Correlation-Id` with any request.
  - Its value is 1-128 characters of `[A-Za-z0-9._:-]`.
  - A service MAY keep it in its audit and logs, next to the trace id.
  - A service MUST NOT trust it for anything but correlation.
  - A value of another shape is ignored: never an error, never logged as it came.
  - `traceparent` is unchanged. A request carries either header, both or neither.
  - The CORS request headers a service allows include it. A service of version 1 ignores an unknown header, but
    a page's request with one its CORS does not allow fails at the preflight. So a client in a page sends it only
    to a service known to allow it. tresor in a page has no statement trace and sends neither header.
- **tresor:** `Caller::Call` sends `ValidCorrelationId(correlation_id)` when it is not empty.
  - The value comes from specs/054's single source: `CurrentTrace().correlation_id`, else the session view's.
  - It is sent for the node and for a session alike.
  - tresor's events keep the correlation id as acl published it, as before. Only the header is held to the shape.
- **The reference server** (`server/`):
  - its CORS allow-list names the header;
  - its request log names `correlation_id` from a well-formed one (`correlationID`).
- No contract change.

## Enforcement & security

- A correlation id grants nothing: it is never read for authentication or authorization.
- The shape keeps header injection and log forging out: no whitespace, no control characters, no `/`, no
  non-ASCII.
- acl chooses the value, and the client behind it. It is no secret, but it may name a client's request: a service
  keeps it where it keeps trace ids.

## Testing

- `test/sql/attach/audit.test`: the fake's `traced` secret echoes the header (`correlation_seen`).
  - A node call with `corr-2` sends it.
  - `corr 3` is not sent, though the event keeps it.
  - A 128-character value is sent; a 129-character one is not.
  - With nothing published, nothing is sent.
- `server/internal/api`: `TestCorrelationID` checks the shape; `TestCORS` checks the preflight allows the header.

## Alternatives considered

- **Sending the correlation id inside `tracestate` or `baggage`**: the protocol defines neither, and a dedicated
  header is plainer for a service to keep.
- **Sending any value acl published**: a header is a place for injection and a log for forging. acl keeps any
  printable byte up to 128 (a space, `/`, `+`, `=`, non-ASCII), and a door copies its client's id as sent. Such an id
  is not sent: it stays on tresor's and acl's events, which `concepts.md` says. Ids made of letters, digits and `.`,
  `_`, `:`, `-` (most request ids, UUIDs, acl's `TRACE` examples) go through.
