# ADR-0008: Short-lived JWTs plus rotating opaque refresh tokens

**Status:** Accepted · **Date:** 2026-11-04

## Context

Authorizing a request needs the caller's identity and permissions. Looking
those up in the database on every request is a round trip on the hot path of
every endpoint. Putting them in a signed token removes the round trip and
removes the ability to revoke.

Sessions need to outlive a short token, which means something long-lived must
exist — and whatever that is becomes the thing worth stealing.

## Decision

**Access tokens are JWTs (HS256), valid 15 minutes.** They carry the user id,
email, role names and the flattened permission set, so authorization costs no
database access. Verification pins the algorithm (`WithValidMethods`),
validates issuer and audience, and allows 30 seconds of clock leeway.

**Refresh tokens are opaque**: 256 bits from the OS CSPRNG, stored as a
SHA-256 in `refresh_tokens`. They **rotate on every use** — each refresh
consumes the presented token and issues a successor in the same family.

**Reuse of a consumed token revokes the entire family.** A replay means the
token was stolen; nothing in the request distinguishes the thief from the
victim, so the session ends for both.

A successor never outlives the original session deadline, so refreshing
frequently cannot extend a session past its absolute lifetime.

## Alternatives considered

**Opaque access tokens with a lookup per request.** Instantly revocable, and a
database round trip on every single request. The right choice for a system
where revocation must be immediate; a poor one for a system where it must be
fast.

**Long-lived JWTs (hours or days).** Removes the refresh flow and makes the
damage window from a stolen token equal to its lifetime. The config validator
refuses any access-token TTL above an hour for exactly this reason.

**JWTs as refresh tokens.** A refresh JWT cannot be revoked, so ending a
session needs a blocklist — which is a database lookup on every refresh, which
is what the JWT was supposed to avoid. It buys nothing and costs revocation.

**Refresh without rotation.** A stolen token works until it expires, and
nobody ever finds out. Rotation is what makes theft *detectable*: the stolen
token works exactly once, and the second use is a signal.

**Argon2 for the refresh token hash.** Wrong tool. The token is 256 bits of
CSPRNG output, so there is no low-entropy secret to protect against offline
guessing — and refresh happens often enough that a deliberately slow hash
would be a self-inflicted performance problem.

## Consequences

**Good.** Authorization is a signature check. Theft of a refresh token is
detected on the next use by either party. A database dump yields no usable
sessions, only SHA-256 digests.

**Bad, and worth stating plainly.** A revoked permission remains effective
until the access token expires — up to 15 minutes. Logging out ends the
session but not the access token already issued. Suspending an account stops
refresh immediately but not the current access token.

**The cost of reuse detection.** A client that retries a refresh after a
network timeout — having actually succeeded — will present a consumed token
and be signed out. That is the correct behaviour and it will generate support
tickets. Clients must not retry a refresh blindly.

**Accepted risk.** HS256 means every verifier holds the signing key. Fine for
one service; not fine the moment a second service needs to verify tokens it
does not issue.

## When to revisit

Move to RS256/EdDSA with a JWKS endpoint as soon as a second service needs to
verify these tokens. Sharing a symmetric key between services means any of
them can mint tokens for all of them.

Move to opaque access tokens with a revocation cache if a regulator or
customer requires sub-minute revocation. That is a product requirement, not a
performance one, and it is the signal to pay the lookup.

Shorten the access-token TTL before lengthening it. Every minute added widens
the revocation window by a minute.
