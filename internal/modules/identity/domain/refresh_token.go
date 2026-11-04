package domain

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"strings"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// refreshTokenBytes is the entropy of an opaque refresh token.
//
// 256 bits, from the OS CSPRNG. This is why the stored form is a plain
// SHA-256 rather than Argon2: there is no low-entropy secret to protect
// against an offline guessing attack, so a slow hash would buy nothing and
// would add its cost to every single refresh.
const refreshTokenBytes = 32

// MaxUserAgentLength bounds what we store from a client-supplied header.
// Without a cap, a client can write megabytes into the table on every login.
const MaxUserAgentLength = 512

// RefreshTokenValue is the plaintext token.
//
// It exists for exactly two moments in its life: when it is minted and when it
// is presented. It is never stored, never logged and never serialised except
// into the one response that hands it to the client — String() makes an
// accidental fmt.Println harmless, and Expose() is the single greppable
// accessor.
type RefreshTokenValue struct {
	raw string
}

// NewRefreshTokenValue mints a token from the OS CSPRNG.
func NewRefreshTokenValue() (RefreshTokenValue, error) {
	buf := make([]byte, refreshTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		// A failing CSPRNG is not something to paper over with a fallback.
		// Issuing a guessable session token would be far worse than refusing
		// to log the user in.
		return RefreshTokenValue{}, err
	}
	return RefreshTokenValue{raw: base64.RawURLEncoding.EncodeToString(buf)}, nil
}

// ParseRefreshTokenValue accepts a token presented by a client.
//
// Checking the shape here means a garbage value costs no database round trip,
// and the error is the same opaque one a genuine miss produces.
func ParseRefreshTokenValue(raw string) (RefreshTokenValue, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(decoded) != refreshTokenBytes {
		return RefreshTokenValue{}, ErrRefreshTokenInvalid
	}
	return RefreshTokenValue{raw: strings.TrimSpace(raw)}, nil
}

// Expose returns the plaintext. Every call site is a place to check.
func (v RefreshTokenValue) Expose() string { return v.raw }

// String masks, so the value cannot reach a log through %v or %s.
func (v RefreshTokenValue) String() string { return "***refresh-token***" }

func (v RefreshTokenValue) IsZero() bool { return v.raw == "" }

// Hash is the stored form.
func (v RefreshTokenValue) Hash() RefreshTokenHash {
	return RefreshTokenHash{sum: sha256.Sum256([]byte(v.raw))}
}

// RefreshTokenHash is the SHA-256 of a token value.
//
// Why the hashing lives in the domain while password hashing lives behind a
// port: a password hash has parameters that must be tuned and migrated over
// time, which is a genuine adapter concern. This has none. It is a fixed,
// parameterless transform that the schema itself depends on — the table
// declares CHECK (octet_length(token_hash) = 32) — so making it swappable
// would be an abstraction with nothing on the other side of it.
type RefreshTokenHash struct {
	sum [sha256.Size]byte
}

// RefreshTokenHashFromBytes rebuilds a hash read from the database.
func RefreshTokenHashFromBytes(b []byte) (RefreshTokenHash, error) {
	if len(b) != sha256.Size {
		return RefreshTokenHash{}, ErrRefreshTokenInvalid
	}
	var h RefreshTokenHash
	copy(h.sum[:], b)
	return h, nil
}

// Bytes returns a copy, so a caller cannot mutate the hash in place.
func (h RefreshTokenHash) Bytes() []byte {
	out := make([]byte, sha256.Size)
	copy(out, h.sum[:])
	return out
}

// Equal compares in constant time. The database lookup is by a unique index on
// this value, so this is belt-and-braces rather than the primary defence — but
// a non-constant-time comparison on a credential is the kind of thing that is
// free to get right and expensive to explain afterwards.
func (h RefreshTokenHash) Equal(o RefreshTokenHash) bool {
	return subtle.ConstantTimeCompare(h.sum[:], o.sum[:]) == 1
}

// SessionMeta is the client context captured with a session.
//
// It backs "your account was accessed from a new device" and incident
// response. Both fields are personal data and inherit the account's retention
// policy; neither is ever used for an authorization decision.
type SessionMeta struct {
	UserAgent string
	// IPAddress must parse as an IP. The column is INET, so an unparseable
	// value would make the INSERT fail — and a malformed header must never be
	// able to stop someone logging in.
	IPAddress string
}

func (m SessionMeta) normalise() SessionMeta {
	ua := strings.TrimSpace(m.UserAgent)
	if len([]rune(ua)) > MaxUserAgentLength {
		ua = string([]rune(ua)[:MaxUserAgentLength])
	}

	ip := strings.TrimSpace(m.IPAddress)
	if ip != "" && net.ParseIP(ip) == nil {
		// Dropped rather than rejected, deliberately. Behind a misconfigured
		// proxy this field is routinely junk, and failing the login over it
		// would turn a cosmetic problem into an outage.
		ip = ""
	}

	return SessionMeta{UserAgent: ua, IPAddress: ip}
}

// RefreshToken is one issued token within a session.
//
// It is an Entity, not an Aggregate Root in its own right: its lifecycle
// belongs to the user's session. It is kept out of the User aggregate on
// purpose, because loading a user would otherwise mean loading every token
// they have ever been issued — an unbounded collection inside an aggregate is
// the classic DDD modelling mistake.
//
// A family is a login session. Every rotation adds a member; presenting a
// member that has already been consumed revokes all of them.
type RefreshToken struct {
	id         kernel.ID
	userID     kernel.ID
	familyID   kernel.ID
	hash       RefreshTokenHash
	expiresAt  time.Time
	revokedAt  *time.Time
	replacedBy *kernel.ID
	meta       SessionMeta
	createdAt  time.Time
}

// IssueRefreshToken mints a token and returns both the record to persist and
// the plaintext to hand back to the client.
//
// Two return values rather than a getter, because the plaintext must not be a
// field: a struct that holds it will eventually be logged, cached or
// marshalled by something that did not know better.
//
// familyID of kernel.NilID starts a new session; passing an existing family
// continues one.
func IssueRefreshToken(
	userID kernel.ID,
	familyID kernel.ID,
	ttl time.Duration,
	meta SessionMeta,
	now time.Time,
) (*RefreshToken, RefreshTokenValue, error) {
	if kernel.IsNil(userID) {
		return nil, RefreshTokenValue{}, ErrUserNotFound
	}
	if ttl <= 0 {
		return nil, RefreshTokenValue{}, ErrRefreshTokenInvalid
	}
	if kernel.IsNil(familyID) {
		familyID = kernel.NewID()
	}

	value, err := NewRefreshTokenValue()
	if err != nil {
		return nil, RefreshTokenValue{}, err
	}

	return &RefreshToken{
		id:        kernel.NewID(),
		userID:    userID,
		familyID:  familyID,
		hash:      value.Hash(),
		expiresAt: now.Add(ttl),
		meta:      meta.normalise(),
		createdAt: now,
	}, value, nil
}

// RehydrateRefreshTokenParams carries the storage representation of a row.
//
// Storage types rather than value objects, for the same reason as
// RehydrateUserParams: unchecked construction stays inside this package
// instead of leaking out as a validation-skipping public constructor.
type RehydrateRefreshTokenParams struct {
	ID         kernel.ID
	UserID     kernel.ID
	FamilyID   kernel.ID
	TokenHash  []byte
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	ReplacedBy *kernel.ID
	UserAgent  string
	IPAddress  string
	CreatedAt  time.Time
}

func RehydrateRefreshToken(p RehydrateRefreshTokenParams) (*RefreshToken, error) {
	hash, err := RefreshTokenHashFromBytes(p.TokenHash)
	if err != nil {
		// A row whose hash is the wrong length cannot have come from this
		// code. Treating it as corrupt beats authenticating against it.
		return nil, err
	}
	return &RefreshToken{
		id:         p.ID,
		userID:     p.UserID,
		familyID:   p.FamilyID,
		hash:       hash,
		expiresAt:  p.ExpiresAt,
		revokedAt:  p.RevokedAt,
		replacedBy: p.ReplacedBy,
		meta:       SessionMeta{UserAgent: p.UserAgent, IPAddress: p.IPAddress},
		createdAt:  p.CreatedAt,
	}, nil
}

func (t *RefreshToken) ID() kernel.ID              { return t.id }
func (t *RefreshToken) UserID() kernel.ID          { return t.userID }
func (t *RefreshToken) FamilyID() kernel.ID        { return t.familyID }
func (t *RefreshToken) Hash() RefreshTokenHash     { return t.hash }
func (t *RefreshToken) ExpiresAt() time.Time       { return t.expiresAt }
func (t *RefreshToken) CreatedAt() time.Time       { return t.createdAt }
func (t *RefreshToken) Meta() SessionMeta          { return t.meta }
func (t *RefreshToken) RevokedAt() *time.Time      { return copyTime(t.revokedAt) }
func (t *RefreshToken) IsRevoked() bool            { return t.revokedAt != nil }
func (t *RefreshToken) IsExpired(n time.Time) bool { return !n.Before(t.expiresAt) }

// ReplacedBy returns the id of the token that superseded this one, for tracing
// a session's history during an incident.
func (t *RefreshToken) ReplacedBy() *kernel.ID {
	if t.replacedBy == nil {
		return nil
	}
	id := *t.replacedBy
	return &id
}

// EnsureUsable is the gate every refresh passes through.
//
// The order is load-bearing: revocation is checked before expiry, because a
// revoked token being replayed is a security event that must be reported as
// reuse even if it has since expired. Reporting it as a plain expiry would
// hide an active attack behind a routine condition.
func (t *RefreshToken) EnsureUsable(now time.Time) error {
	if t.IsRevoked() {
		return ErrRefreshTokenReuse
	}
	if t.IsExpired(now) {
		return ErrRefreshTokenExpired
	}
	return nil
}

// Rotate consumes this token and mints its successor in the same family.
//
// Rotation on every use is what makes theft detectable. A stolen token works
// exactly once; the moment either party uses it again, the replay hits the
// revoked record and the whole family is torn down.
func (t *RefreshToken) Rotate(ttl time.Duration, meta SessionMeta, now time.Time) (*RefreshToken, RefreshTokenValue, error) {
	if err := t.EnsureUsable(now); err != nil {
		return nil, RefreshTokenValue{}, err
	}

	successor, value, err := IssueRefreshToken(t.userID, t.familyID, ttl, meta, now)
	if err != nil {
		return nil, RefreshTokenValue{}, err
	}

	// The successor must never outlive the session's absolute deadline.
	// Without this clamp, a client that refreshes often enough would hold a
	// session open forever, which defeats the point of having a maximum
	// session lifetime at all.
	if successor.expiresAt.After(t.expiresAt) {
		successor.expiresAt = t.expiresAt
	}

	t.revokedAt = &now
	id := successor.id
	t.replacedBy = &id

	return successor, value, nil
}

// Revoke ends this token. Idempotent: revoking twice keeps the first
// timestamp, which is the one that matters for an audit.
func (t *RefreshToken) Revoke(now time.Time) {
	if t.revokedAt == nil {
		t.revokedAt = &now
	}
}
