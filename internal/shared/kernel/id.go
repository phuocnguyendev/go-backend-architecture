// Package kernel holds domain primitives shared across every bounded context.
//
// Rule: this package may import the standard library and nothing else of
// consequence. It must never import gin, gorm, redis or anything from
// internal/platform. If you are tempted to add infrastructure here, it belongs
// in internal/platform instead.
package kernel

import (
	"github.com/google/uuid"
)

// ID is the identifier type used by every aggregate in the system.
//
// It is a type alias (not a defined type) on purpose: aliasing means database
// drivers, JSON marshalling and uuid helpers all keep working without us
// re-implementing sql.Scanner, driver.Valuer and the marshal interfaces. The
// type safety a defined type would buy is not worth that boilerplate here.
type ID = uuid.UUID

// NilID is the zero identifier. A persisted aggregate must never hold it.
var NilID = uuid.Nil

// NewID returns a fresh UUIDv7.
//
// v7 is time-ordered, which keeps B-tree index inserts local instead of
// scattering them across the whole index the way v4 does. Generating it in Go
// (rather than with a Postgres default) lets an aggregate own its identity
// before it is ever persisted, which is what makes domain events referencing
// the new ID possible inside the same transaction.
func NewID() ID {
	id, err := uuid.NewV7()
	if err != nil {
		// NewV7 only fails if the system entropy source fails. Falling back to
		// v4 keeps the system available; we lose index locality, not
		// correctness.
		return uuid.New()
	}
	return id
}

// ParseID converts an external string (path param, cursor, JWT claim) into an
// ID. Callers must treat a non-nil error as a 400/404, never as an internal
// error.
func ParseID(s string) (ID, error) {
	return uuid.Parse(s)
}

// IsNil reports whether the identifier is unset.
func IsNil(id ID) bool { return id == uuid.Nil }
