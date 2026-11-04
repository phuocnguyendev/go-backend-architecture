# ADR-0013: One error envelope, with stable machine-readable codes

**Status:** Accepted · **Date:** 2026-11-04

## Context

APIs that let each handler choose its own status code end up returning 400,
404, 409 and 422 for the same condition on four different endpoints. Clients
then branch on error *messages*, which breaks the moment someone fixes a typo.

And an error that reaches a client carrying an unwrapped internal cause leaks
table names, query fragments and file paths.

## Decision

**One envelope.** Every response is `{"data": ...}` or
`{"error": {"code", "message", "details", "request_id", "timestamp"}}`, so
clients write one parser rather than one per endpoint.

**One translation point per module.** `application/errs.Translate` is the only
place a domain error becomes a code and a category. Adding a failure mode
means touching that file and nothing else.

**Category, not status.** The application layer produces an `apperr.Kind`
(validation, not found, conflict, unauthorized, forbidden, rate limited,
unavailable, internal). `platform/httpx.statusFor` is the single
`Kind -> status` map. No handler names a status code.

**Codes are stable, messages are not.** `USER_EMAIL_TAKEN` is contract;
"That email address is already registered" is copy and may change. The API
documentation says so explicitly.

**Unclassified errors become 500 with no detail.** `apperr.From` treats
anything unrecognised as internal. The full cause, including the wrapped
chain, goes to the logs with the request id; the client gets the request id
and nothing else.

## Alternatives considered

**RFC 7807 (`application/problem+json`).** A real standard, and a reasonable
choice. Rejected because it would mean two envelope shapes — `problem+json`
for errors and something else for success — and because `type` as a URI is
ceremony that nobody dereferences. The structure here is the same idea with a
`code` string instead.

**HTTP status alone.** Not enough resolution. A 409 might be "email taken" or
"version conflict", and the client's correct response differs completely.

**Per-handler error handling.** How the 400/404/409/422 mess happens.

**Exposing the underlying error message.** Convenient during development and
an information leak in production. The request id is the bridge instead: the
user quotes it, an engineer finds the exact request and its full cause.

## Consequences

**Good.** One client parser. Consistent status codes by construction, because
no handler chooses one. A new failure mode is one case in one switch. 500s
never leak internals.

**Bad.** Indirection: an error passes through `errs.Translate`, `apperr.Kind`
and `statusFor` before it becomes a status. Every new error code must be added
to `apperr/codes.go`, which is deliberate friction — it is the list clients
depend on.

**Accepted risk.** Collapsing distinct causes into one code loses information.
That is sometimes the point: "unknown account" and "wrong password" are
deliberately the same code and the same message, because distinguishing them
turns the login endpoint into an account enumerator.

## When to revisit

Adopt RFC 7807 if an external consumer or an API gateway requires it. The
mapping is mechanical: `code` becomes `type`, `message` becomes `title`.

Split a code when clients are parsing a message to tell two cases apart —
that is the signal that one code is carrying two meanings.
