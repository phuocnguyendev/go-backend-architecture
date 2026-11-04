package database

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
)

// PostgreSQL SQLSTATE codes we act on. See
// https://www.postgresql.org/docs/current/errcodes-appendix.html
const (
	SQLStateUniqueViolation     = "23505"
	SQLStateForeignKeyViolation = "23503"
	SQLStateCheckViolation      = "23514"
	SQLStateNotNullViolation    = "23502"
	SQLStateSerializationFail   = "40001"
	SQLStateDeadlockDetected    = "40P01"
	SQLStateQueryCanceled       = "57014" // statement_timeout fired
)

// IsNotFound reports a missing row. Repositories translate this into the
// module's own domain error (domain.ErrUserNotFound), so no layer above
// infrastructure ever imports gorm to check for absence.
func IsNotFound(err error) bool {
	return errors.Is(err, gorm.ErrRecordNotFound)
}

// ConstraintViolation extracts the SQLSTATE and the constraint name from a
// driver error.
//
// Catching the violation rather than pre-checking with a SELECT is the correct
// pattern for uniqueness: a check-then-insert has a race window, and under
// concurrency two requests will both see "available" and one will still fail
// on the index. We therefore do both — a friendly pre-check for the common
// case, and this translation as the authoritative guard.
func ConstraintViolation(err error) (sqlState, constraint string, ok bool) {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return "", "", false
	}
	return pgErr.Code, pgErr.ConstraintName, true
}

// IsUniqueViolation reports whether err is a unique-index violation, optionally
// for one specific constraint. Pass the constraint name so that adding a second
// unique index later cannot silently change which domain error is returned.
func IsUniqueViolation(err error, constraint string) bool {
	state, name, ok := ConstraintViolation(err)
	if !ok || state != SQLStateUniqueViolation {
		return false
	}
	return constraint == "" || name == constraint
}

// IsForeignKeyViolation reports a referential integrity failure, typically
// meaning a referenced row (a role, an owner) does not exist.
func IsForeignKeyViolation(err error, constraint string) bool {
	state, name, ok := ConstraintViolation(err)
	if !ok || state != SQLStateForeignKeyViolation {
		return false
	}
	return constraint == "" || name == constraint
}

// IsRetryable reports whether the operation failed for a transient reason and
// the whole transaction can safely be retried. Serialization failures and
// deadlocks are the database telling us to try again, not that the request was
// invalid.
func IsRetryable(err error) bool {
	state, _, ok := ConstraintViolation(err)
	if !ok {
		return false
	}
	return state == SQLStateSerializationFail || state == SQLStateDeadlockDetected
}
