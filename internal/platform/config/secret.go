package config

import "encoding"

// Secret wraps a sensitive string so that it cannot be leaked by accident.
//
// The failure mode this prevents is real and common: someone adds
// log.Info().Interface("config", cfg) during an incident, and the database
// password ends up in a log aggregator that half the company can read. Secret
// makes that impossible by construction — String, MarshalText and the %v/%s
// verbs all render a mask. Reading the real value requires calling Reveal(),
// which is greppable in review.
type Secret struct {
	value string
}

// NewSecret is used by tests and by code that builds config programmatically.
func NewSecret(v string) Secret { return Secret{value: v} }

// Reveal returns the plaintext. Call it only where the value is actually
// needed (building a DSN, signing a token) and never pass the result on to a
// logger.
func (s Secret) Reveal() string { return s.value }

// IsZero reports whether the secret was never set, so startup validation can
// fail fast instead of booting with an empty signing key.
func (s Secret) IsZero() bool { return s.value == "" }

// String satisfies fmt.Stringer, covering %v, %s and most logging paths.
func (s Secret) String() string {
	if s.value == "" {
		return ""
	}
	return "***redacted***"
}

// MarshalText covers encoding/json, which prefers TextMarshaler over Stringer.
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText lets the env parser populate the field.
func (s *Secret) UnmarshalText(b []byte) error {
	s.value = string(b)
	return nil
}

var (
	_ encoding.TextMarshaler   = Secret{}
	_ encoding.TextUnmarshaler = (*Secret)(nil)
)
