package domain

import (
	"strings"
	"unicode"
)

// PasswordPolicy is the business rule for password strength. It lives in the
// domain because it is a business decision, not a technical one — but note
// that the *hashing algorithm* does not live here. Argon2 is infrastructure;
// "a password must be at least 12 characters" is domain.
type PasswordPolicy struct {
	MinLength int
	// MaxLength bounds the input to the hash function. Without it, a 10MB
	// "password" makes the server burn ~seconds of CPU and memory per login
	// attempt, which is a trivially cheap denial-of-service.
	MaxLength        int
	RequireUpper     bool
	RequireLower     bool
	RequireDigit     bool
	ForbidCommonList bool
}

// DefaultPasswordPolicy is OWASP-aligned: length does far more work than
// symbol requirements, which mostly push users towards "Password1!".
func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{
		MinLength:        12,
		MaxLength:        128,
		RequireUpper:     true,
		RequireLower:     true,
		RequireDigit:     true,
		ForbidCommonList: true,
	}
}

// RawPassword is a validated plaintext password on its way to the hasher.
//
// It exists so that a plain string carrying a password cannot be passed around
// by accident, and so that the policy check happens exactly once, at
// construction. The value never leaves the process and is never stored.
type RawPassword struct {
	value string
}

// NewRawPassword applies the policy. The error lists every failed rule at once
// so the user is not forced through "too short" then "needs a digit" one round
// trip at a time.
func NewRawPassword(plain string, p PasswordPolicy) (RawPassword, error) {
	var reasons []string

	// Length is counted in runes, not bytes: a 12-character passphrase in a
	// non-Latin script would otherwise be rejected or accepted inconsistently.
	runes := []rune(plain)
	if len(runes) < p.MinLength {
		reasons = append(reasons, "must be at least "+itoa(p.MinLength)+" characters")
	}
	if p.MaxLength > 0 && len(runes) > p.MaxLength {
		reasons = append(reasons, "must be at most "+itoa(p.MaxLength)+" characters")
	}

	var hasUpper, hasLower, hasDigit bool
	for _, r := range runes {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	if p.RequireUpper && !hasUpper {
		reasons = append(reasons, "must contain an uppercase letter")
	}
	if p.RequireLower && !hasLower {
		reasons = append(reasons, "must contain a lowercase letter")
	}
	if p.RequireDigit && !hasDigit {
		reasons = append(reasons, "must contain a digit")
	}
	if p.ForbidCommonList && isCommonPassword(plain) {
		reasons = append(reasons, "is among the most commonly used passwords")
	}

	if len(reasons) > 0 {
		return RawPassword{}, &PasswordPolicyError{Reasons: reasons}
	}
	return RawPassword{value: plain}, nil
}

// Expose returns the plaintext for the hasher. It is named to be conspicuous
// in review: any call site other than a password hasher is a bug.
func (p RawPassword) Expose() string { return p.value }

func (p RawPassword) IsZero() bool { return p.value == "" }

// String deliberately masks, so a password cannot reach a log through %v.
func (p RawPassword) String() string { return "***redacted***" }

// commonPasswords is a token sample. In production this is replaced by a
// bloom filter over a real breach corpus (Have I Been Pwned's k-anonymity API
// or a local list), checked asynchronously so it cannot block a signup.
var commonPasswords = map[string]struct{}{
	"password":      {},
	"password123":   {},
	"123456789012":  {},
	"qwerty123456":  {},
	"administrator": {},
	"letmein12345":  {},
}

func isCommonPassword(s string) bool {
	_, ok := commonPasswords[strings.ToLower(s)]
	return ok
}

// PasswordHash is the encoded hash as stored. The domain treats it as an
// opaque string: it knows a user has one, not how it was produced.
//
// Keeping the algorithm out of the domain is what lets us migrate from Argon2
// to whatever replaces it by changing one infrastructure adapter.
type PasswordHash struct {
	encoded string
}

// NewPasswordHash wraps an encoded hash produced by the infrastructure hasher.
func NewPasswordHash(encoded string) (PasswordHash, error) {
	if strings.TrimSpace(encoded) == "" {
		return PasswordHash{}, ErrPasswordHashing
	}
	// PHC string format, e.g. $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>.
	// Checking the shape here catches a plaintext password accidentally being
	// stored in the hash column, which is a catastrophic bug worth one cheap
	// assertion.
	if !strings.HasPrefix(encoded, "$") {
		return PasswordHash{}, ErrPasswordHashing
	}
	return PasswordHash{encoded: encoded}, nil
}

func (h PasswordHash) String() string { return h.encoded }
func (h PasswordHash) IsZero() bool   { return h.encoded == "" }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// VerifiedPassword wraps a plaintext that has ALREADY been proven correct
// against a stored hash, skipping the policy check.
//
// It exists for exactly one caller: the transparent rehash at login. Running
// the current policy there would be actively harmful — the passwords most in
// need of a stronger hash are the oldest ones, which are precisely the ones a
// tightened policy now rejects. Refusing to rehash them would leave the
// weakest hashes in the database forever.
//
// This is NOT a general-purpose escape hatch. Any path that accepts a password
// from a client must go through NewRawPassword.
func VerifiedPassword(plain string) RawPassword {
	return RawPassword{value: plain}
}
