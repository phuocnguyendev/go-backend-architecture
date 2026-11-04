package domain

import (
	"strings"
	"unicode"
)

const (
	MinFullNameLength = 1
	MaxFullNameLength = 255
)

// FullName is a value object over a person's display name.
//
// It earns its place because it does real normalisation — collapsing runs of
// whitespace and stripping control characters — rather than merely wrapping a
// string. Without that, "An  Nguyen" and "An Nguyen" are different values that
// look identical in the UI, and a user who pastes a name with a trailing
// zero-width space gets a row nobody can search for.
type FullName struct {
	value string
}

func NewFullName(raw string) (FullName, error) {
	// Drop control and format characters (including zero-width joiners and
	// direction overrides). Direction-override characters in particular can be
	// used to make a display name render as something else entirely, which is
	// a real impersonation vector in any UI that shows user-supplied names.
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, raw)

	// Collapse internal whitespace runs to a single space and trim the ends.
	fields := strings.Fields(cleaned)
	v := strings.Join(fields, " ")

	runes := []rune(v)
	if len(runes) < MinFullNameLength || len(runes) > MaxFullNameLength {
		return FullName{}, ErrInvalidFullName
	}

	// Require at least one letter. "123" and "---" are not names, and allowing
	// them produces support tickets rather than signups.
	hasLetter := false
	for _, r := range runes {
		if unicode.IsLetter(r) {
			hasLetter = true
			break
		}
	}
	if !hasLetter {
		return FullName{}, ErrInvalidFullName
	}

	return FullName{value: v}, nil
}

// MustFullName is a test helper and panics on invalid input.
func MustFullName(raw string) FullName {
	n, err := NewFullName(raw)
	if err != nil {
		panic("domain.MustFullName: " + raw + ": " + err.Error())
	}
	return n
}

func (n FullName) String() string            { return n.value }
func (n FullName) IsZero() bool              { return n.value == "" }
func (n FullName) Equal(other FullName) bool { return n.value == other.value }
