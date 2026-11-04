// Package domain is the identity bounded context's model.
//
// Ubiquitous language used here, and therefore in the code, the database, the
// API and the conversations with the business:
//
//	User          someone who can authenticate. Not "account", not "member".
//	Activate      make a pending user able to sign in (after email verification)
//	Suspend       temporarily block sign-in; reversible, retains all data
//	Deactivate    permanently end access; terminal, retains data for audit
//	Role          a named bundle of permissions
//	Permission    a "<resource>:<action>" capability, e.g. "user:create"
//
// Note what the language does NOT contain: "disable", "ban", "delete user".
// Those words appear nowhere, because the business does not use them and three
// synonyms for one concept is how a model starts to rot.
//
// This package imports the standard library and internal/shared/kernel. It
// imports no framework, no database driver and nothing from internal/platform.
// test/architecture_test.go enforces that.
package domain

import (
	"errors"
	"fmt"
	"strings"
)

// Sentinel errors are the domain's vocabulary of failure. The application
// layer translates them into transport-neutral application errors in exactly
// one place, so the domain never learns what an HTTP status code is.
var (
	ErrUserNotFound    = errors.New("user not found")
	ErrEmailInUse      = errors.New("email address is already in use")
	ErrInvalidEmail    = errors.New("email address is not valid")
	ErrInvalidFullName = errors.New("full name is not valid")
	ErrWeakPassword    = errors.New("password does not meet the policy")
	ErrPasswordHashing = errors.New("password hash is not valid")

	// ErrInvalidStateTransition is returned whenever a caller asks for a state
	// change the lifecycle does not allow. The aggregate is the only place
	// that decides this.
	ErrInvalidStateTransition = errors.New("invalid status transition")

	// ErrNotAuthenticatable means the user exists but may not sign in right
	// now (pending, suspended, deactivated or deleted).
	ErrNotAuthenticatable = errors.New("user may not authenticate")

	// ErrVersionConflict signals a lost-update race: someone else modified the
	// row between our read and our write. The caller should re-read and retry,
	// not blindly overwrite.
	ErrVersionConflict = errors.New("user was modified by another request")

	ErrRoleNotFound      = errors.New("role not found")
	ErrInvalidPermission = errors.New("permission is not valid")
)

// PasswordPolicyError carries the specific reasons a password was rejected so
// the API can tell the user what to fix, while still matching
// errors.Is(err, ErrWeakPassword) for the generic case.
type PasswordPolicyError struct {
	Reasons []string
}

func (e *PasswordPolicyError) Error() string {
	return fmt.Sprintf("%s: %s", ErrWeakPassword.Error(), strings.Join(e.Reasons, "; "))
}

// Is lets callers write errors.Is(err, ErrWeakPassword) without caring whether
// they received the detailed variant.
func (e *PasswordPolicyError) Is(target error) bool { return target == ErrWeakPassword }

// StateTransitionError names the attempted transition, which turns an opaque
// 409 into a log line someone can act on.
type StateTransitionError struct {
	From   UserStatus
	To     UserStatus
	Action string
}

func (e *StateTransitionError) Error() string {
	return fmt.Sprintf("%s: cannot %s a user in status %q (would move to %q)",
		ErrInvalidStateTransition.Error(), e.Action, e.From, e.To)
}

func (e *StateTransitionError) Is(target error) bool { return target == ErrInvalidStateTransition }

// Authentication failures.
//
// These are deliberately coarse. The caller of a login endpoint learns only
// that the attempt failed, never whether the address is registered, whether
// the password was close, or whether the session was revoked rather than
// expired — each of those is a free oracle for an attacker.
var (
	// ErrInvalidCredentials covers "no such user" and "wrong password"
	// alike. Collapsing them is the whole point: a distinct "unknown email"
	// response turns the login endpoint into an account enumerator.
	ErrInvalidCredentials = errors.New("email address or password is incorrect")

	ErrRefreshTokenNotFound = errors.New("refresh token not found")
	ErrRefreshTokenExpired  = errors.New("refresh token has expired")
	ErrRefreshTokenInvalid  = errors.New("refresh token is malformed")

	// ErrRefreshTokenReuse means a token that had already been rotated away
	// was presented again. Either the token was stolen and the thief is using
	// it, or it was stolen and the legitimate client is using it — and nothing
	// in the request distinguishes the two. The only safe response is to end
	// the whole session, which is what the family revocation does.
	ErrRefreshTokenReuse = errors.New("refresh token was already used")
)
