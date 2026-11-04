// Package port declares the outbound dependencies of the identity use cases.
//
// These interfaces are owned by the application layer and implemented in
// infrastructure, which is what makes the dependency arrow point inward: the
// use case says "I need something that can hash a password", and the Argon2
// adapter satisfies that, rather than the use case reaching for Argon2 itself.
//
// Why these live here and the write-side UserRepository lives in domain: a
// repository speaks in aggregates and is part of the domain's own vocabulary.
// A password hasher, a clock, a token issuer and a read store shaped for one
// screen are not domain concepts — they are things a use case happens to need.
// Putting each interface where its vocabulary belongs keeps both packages
// honest.
package port

import (
	"context"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// Clock exists so that no business code calls time.Now().
//
// Every domain method already takes `now` as a parameter; this is where that
// value comes from. Injecting it means a test for "a refresh token issued 31
// days ago" is three lines and deterministic, instead of involving a sleep or
// a package-level variable that other tests race against.
type Clock interface {
	Now() time.Time
}

// SystemClock is the production implementation. It lives here rather than in
// infrastructure because there is nothing to adapt — wrapping time.Now() in
// its own package would be ceremony.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now().UTC() }

// FixedClock is the test implementation.
type FixedClock struct{ T time.Time }

func (c FixedClock) Now() time.Time { return c.T }

// PasswordHasher adapts a password-hashing algorithm.
//
// The interface deliberately says nothing about Argon2. Hashing algorithms are
// replaced roughly once a decade, and when that happens only the adapter and
// one line of wiring should change.
type PasswordHasher interface {
	// Hash produces an encoded hash that carries its own parameters, so the
	// cost can be raised later without invalidating existing hashes.
	Hash(raw domain.RawPassword) (domain.PasswordHash, error)

	// Verify checks a candidate password against a stored hash.
	//
	// It returns needsRehash when the stored hash used weaker parameters than
	// the current configuration. The caller — which has the plaintext in hand
	// exactly once, at login — re-hashes and saves, so the fleet upgrades
	// itself as users sign in rather than requiring a password reset.
	//
	// Implementations must take the same amount of time whether or not the
	// password matches, and must not short-circuit on a malformed hash.
	Verify(hash domain.PasswordHash, candidate string) (ok bool, needsRehash bool, err error)

	// DummyVerify burns the same work as a real Verify and discards it.
	//
	// It is on the interface rather than hidden in the adapter because the use
	// case is the thing that knows it has an unequal path to hide: login must
	// take the same time whether or not the address is registered. Without
	// this call, "unknown email" returns in microseconds while "wrong
	// password" takes the full Argon2 cost, and the difference is measurable
	// over the network — an account enumerator that no amount of careful
	// wording in the response body can close.
	DummyVerify()
}

// AccessTokenClaims is the payload of a short-lived access token.
//
// Permissions are embedded so that the common case — "may this request do
// this?" — costs no database round trip. The trade is that a revoked
// permission remains effective until the token expires, which is why the
// access-token TTL is minutes rather than hours.
type AccessTokenClaims struct {
	UserID      kernel.ID
	Email       string
	Roles       []string
	Permissions []string
	IssuedAt    time.Time
	ExpiresAt   time.Time
	// TokenID is the jti. It is what a future "revoke this specific token"
	// feature would key on.
	TokenID string
}

// TokenIssuer mints and verifies access tokens.
type TokenIssuer interface {
	IssueAccessToken(claims AccessTokenClaims) (token string, err error)
	// ParseAccessToken validates the signature, the expiry, the issuer and the
	// audience. A failure is always indistinguishable from the caller's point
	// of view: an attacker must not learn which check rejected them.
	ParseAccessToken(token string) (AccessTokenClaims, error)
	AccessTokenTTL() time.Duration
}

// Outbox appends domain events for asynchronous publication.
//
// Append MUST be called inside the same transaction as the state change that
// produced the events. That is the whole point: the row and the event commit
// together or not at all. An implementation that opens its own transaction
// would reintroduce exactly the dual-write problem the outbox exists to solve.
type Outbox interface {
	Append(ctx context.Context, events []kernel.DomainEvent) error
}
