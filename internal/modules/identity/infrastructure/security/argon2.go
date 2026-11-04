// Package security holds the cryptographic adapters: password hashing and
// token issuance.
//
// These are the implementations of port.PasswordHasher and port.TokenIssuer.
// Nothing in the domain or the application layer knows that Argon2 or JWT is
// involved — which is the point, because both will eventually be replaced.
package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
)

// Argon2Params are the cost parameters.
//
// Argon2id is the current OWASP recommendation and beats bcrypt for one
// specific reason: it is memory-hard. bcrypt's cost is CPU time, which a GPU
// or an ASIC parallelises cheaply. Argon2id's cost is 64MB of RAM per hash,
// and RAM is what attackers cannot buy by the thousand.
//
// When hardening, raise Memory first. Doubling memory doubles an attacker's
// hardware cost; doubling iterations only doubles their time.
type Argon2Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

func Argon2ParamsFromConfig(c config.Auth) Argon2Params {
	return Argon2Params{
		Memory:      c.Argon2Memory,
		Iterations:  c.Argon2Iterations,
		Parallelism: c.Argon2Parallelism,
		SaltLength:  c.Argon2SaltLength,
		KeyLength:   c.Argon2KeyLength,
	}
}

var (
	errMalformedHash   = errors.New("malformed password hash")
	errUnsupportedAlgo = errors.New("unsupported password hash algorithm")
)

// Argon2Hasher implements port.PasswordHasher.
type Argon2Hasher struct {
	params Argon2Params
}

var _ port.PasswordHasher = (*Argon2Hasher)(nil)

func NewArgon2Hasher(p Argon2Params) *Argon2Hasher {
	return &Argon2Hasher{params: p}
}

// Hash produces a PHC-format string:
//
//	$argon2id$v=19$m=65536,t=3,p=2$<base64 salt>$<base64 hash>
//
// Storing the parameters inside the hash is what makes the cost upgradable.
// Raise the configured memory next year and old hashes still verify with their
// own parameters, then get re-hashed on the user's next successful login. The
// alternative — parameters in config only — means a cost change invalidates
// every stored password at once.
func (h *Argon2Hasher) Hash(raw domain.RawPassword) (domain.PasswordHash, error) {
	salt := make([]byte, h.params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		// A failing CSPRNG is not something to paper over: hashing with a
		// predictable salt is worse than failing the request.
		return domain.PasswordHash{}, fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey(
		[]byte(raw.Expose()),
		salt,
		h.params.Iterations,
		h.params.Memory,
		h.params.Parallelism,
		h.params.KeyLength,
	)

	encoded := fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		h.params.Memory, h.params.Iterations, h.params.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
	return domain.NewPasswordHash(encoded)
}

// Verify checks a candidate password and reports whether the stored hash
// should be upgraded.
func (h *Argon2Hasher) Verify(stored domain.PasswordHash, candidate string) (ok bool, needsRehash bool, err error) {
	params, salt, want, err := decodeHash(stored.String())
	if err != nil {
		return false, false, err
	}

	got := argon2.IDKey(
		[]byte(candidate),
		salt,
		params.Iterations,
		params.Memory,
		params.Parallelism,
		uint32(len(want)),
	)

	// Constant-time comparison. A byte-by-byte compare leaks, through timing,
	// how many leading bytes matched — which turns an infeasible search for
	// the whole digest into a feasible one, byte by byte.
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}

	// The password was correct, so we hold the plaintext — the one moment when
	// re-hashing is possible without asking the user to do anything. If the
	// stored hash used weaker parameters than we now require, the caller saves
	// an upgraded hash and the fleet migrates itself as people sign in.
	return true, h.outdated(params), nil
}

func (h *Argon2Hasher) outdated(p Argon2Params) bool {
	return p.Memory < h.params.Memory ||
		p.Iterations < h.params.Iterations ||
		p.Parallelism < h.params.Parallelism
}

// DummyVerify performs a hash with the configured parameters and discards the
// result.
//
// It exists for one purpose: the login handler calls it when the email does
// not exist, so that "unknown user" takes the same ~50ms as "wrong password".
// Without it, response time alone reveals which email addresses are
// registered, which is a user-enumeration vulnerability that no amount of
// identical error messaging can cover up.
func (h *Argon2Hasher) DummyVerify() {
	salt := make([]byte, h.params.SaltLength)
	_, _ = rand.Read(salt)
	_ = argon2.IDKey([]byte("dummy-password-for-timing-equalisation"), salt,
		h.params.Iterations, h.params.Memory, h.params.Parallelism, h.params.KeyLength)
}

// decodeHash parses the PHC string back into its parts.
func decodeHash(encoded string) (p Argon2Params, salt, key []byte, err error) {
	parts := strings.Split(encoded, "$")
	// ["", "argon2id", "v=19", "m=...,t=...,p=...", salt, key]
	if len(parts) != 6 {
		return p, nil, nil, errMalformedHash
	}
	if parts[1] != "argon2id" {
		// Refuse rather than guess. If bcrypt hashes are ever migrated in,
		// that is a deliberate second code path, not a silent fallback.
		return p, nil, nil, errUnsupportedAlgo
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return p, nil, nil, errMalformedHash
	}
	if version != argon2.Version {
		return p, nil, nil, errUnsupportedAlgo
	}

	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d",
		&p.Memory, &p.Iterations, &p.Parallelism); err != nil {
		return p, nil, nil, errMalformedHash
	}

	if salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil {
		return p, nil, nil, errMalformedHash
	}
	if key, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil {
		return p, nil, nil, errMalformedHash
	}

	p.SaltLength = uint32(len(salt))
	p.KeyLength = uint32(len(key))
	return p, salt, key, nil
}
