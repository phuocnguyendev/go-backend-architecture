package domain

import (
	"net/mail"
	"strings"
)

// MaxEmailLength matches the users.email column and RFC 5321's practical
// limit. The database CHECK and this constant must be changed together.
const MaxEmailLength = 255

// Email is a value object: immutable, compared by value, and impossible to
// construct in an invalid state.
//
// This is the clearest payoff of a value object over a plain string. With a
// string, every function that accepts an email has to ask "is this validated?
// is it normalised? was it lowercased before the uniqueness check?" — and the
// answer differs per call site, which is how "Bob@x.com" and "bob@x.com"
// become two accounts. With Email, if you hold one, it is valid and normalised.
// There is no other way to get one.
type Email struct {
	value string
}

// NewEmail validates and normalises a raw address.
//
// Normalisation is lowercasing only. We deliberately do NOT strip Gmail-style
// dots or "+tag" suffixes: those rules are provider-specific, change over time,
// and silently merging two addresses the user considers distinct is far worse
// than allowing both.
func NewEmail(raw string) (Email, error) {
	v := strings.ToLower(strings.TrimSpace(raw))

	if v == "" {
		return Email{}, ErrInvalidEmail
	}
	if len(v) > MaxEmailLength {
		return Email{}, ErrInvalidEmail
	}

	addr, err := mail.ParseAddress(v)
	if err != nil {
		return Email{}, ErrInvalidEmail
	}
	// ParseAddress accepts `Display Name <a@b.com>`; we want the bare address
	// only, and we want the input to have been the bare address.
	if addr.Address != v {
		return Email{}, ErrInvalidEmail
	}

	at := strings.LastIndex(v, "@")
	local, domain := v[:at], v[at+1:]
	if local == "" || domain == "" {
		return Email{}, ErrInvalidEmail
	}
	// Require a dotted domain. mail.ParseAddress happily accepts "user@local",
	// which is valid on an internal network but is never a real signup.
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return Email{}, ErrInvalidEmail
	}

	return Email{value: v}, nil
}

// MustEmail is a test helper. It panics on invalid input, so it must never be
// used on a path that handles user input.
func MustEmail(raw string) Email {
	e, err := NewEmail(raw)
	if err != nil {
		panic("domain.MustEmail: " + raw + ": " + err.Error())
	}
	return e
}

func (e Email) String() string { return e.value }
func (e Email) IsZero() bool   { return e.value == "" }

// Equal compares by value, which is the defining property of a value object.
func (e Email) Equal(other Email) bool { return e.value == other.value }

// Domain returns the part after '@', used for allowlist checks and metrics.
func (e Email) Domain() string {
	at := strings.LastIndex(e.value, "@")
	if at < 0 {
		return ""
	}
	return e.value[at+1:]
}

// Masked renders the address for logs and support tooling: "jo••@example.com".
// Logging full email addresses puts personal data into systems with much
// looser access control than the database it came from.
func (e Email) Masked() string {
	at := strings.LastIndex(e.value, "@")
	if at <= 0 {
		return "***"
	}
	local := e.value[:at]
	if len(local) <= 2 {
		return "**" + e.value[at:]
	}
	return local[:2] + strings.Repeat("*", len(local)-2) + e.value[at:]
}
