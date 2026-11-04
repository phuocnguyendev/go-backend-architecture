// Package errs translates identity domain errors into application errors.
//
// This is the ONLY place in the module where a domain error is mapped to a
// code and a category. Handlers call Translate and return the result; the HTTP
// layer turns the category into a status. The consequence is that adding a new
// failure mode means touching this file and nothing else — no handler, no
// router, no middleware.
//
// The inverse arrangement, where each handler decides its own status codes, is
// how an API ends up returning 400, 404, 409 and 422 for the same condition on
// four different endpoints.
package errs

import (
	"errors"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
)

// Translate maps an error from the domain or a port into an *apperr.Error.
//
// Order matters: the most specific matches come first, because the detailed
// error types deliberately satisfy errors.Is for their generic sentinel.
func Translate(err error) error {
	if err == nil {
		return nil
	}

	// Already translated — e.g. a nested use case, or an error the handler
	// constructed itself.
	var appErr *apperr.Error
	if errors.As(err, &appErr) {
		return appErr
	}

	// Password policy failures carry the specific reasons, which the client
	// needs in order to tell the user what to fix.
	var policyErr *domain.PasswordPolicyError
	if errors.As(err, &policyErr) {
		out := apperr.Validation(apperr.CodeUserWeakPassword, "The password does not meet the policy")
		for _, reason := range policyErr.Reasons {
			out = out.WithDetails(apperr.FieldError{Field: "password", Rule: reason})
		}
		return out.WithCause(err)
	}

	// Lifecycle violations name the attempted transition in the log while
	// giving the client a message it can act on.
	var stateErr *domain.StateTransitionError
	if errors.As(err, &stateErr) {
		return apperr.Conflict(apperr.CodeUserInvalidState, stateErr.Error()).WithCause(err)
	}

	switch {
	case errors.Is(err, domain.ErrUserNotFound), errors.Is(err, port.ErrNotFound):
		// 404 for "does not exist" and for "exists but you may not see it"
		// alike. Distinguishing them tells a prober which user ids are real.
		return apperr.NotFound(apperr.CodeUserNotFound, "User not found").WithCause(err)

	case errors.Is(err, domain.ErrEmailInUse):
		return apperr.Conflict(apperr.CodeUserEmailTaken, "That email address is already registered").
			WithDetails(apperr.FieldError{Field: "email", Rule: "unique"}).
			WithCause(err)

	case errors.Is(err, domain.ErrInvalidEmail):
		return apperr.Validation(apperr.CodeUserInvalidEmail, "The email address is not valid").
			WithDetails(apperr.FieldError{Field: "email", Rule: "email"}).
			WithCause(err)

	case errors.Is(err, domain.ErrInvalidFullName):
		return apperr.Validation(apperr.CodeUserInvalidName, "The full name is not valid").
			WithDetails(apperr.FieldError{Field: "full_name", Rule: "name"}).
			WithCause(err)

	case errors.Is(err, domain.ErrWeakPassword):
		return apperr.Validation(apperr.CodeUserWeakPassword, "The password does not meet the policy").
			WithCause(err)

	case errors.Is(err, domain.ErrInvalidStateTransition):
		return apperr.Conflict(apperr.CodeUserInvalidState, "The user is not in a state that allows this operation").
			WithCause(err)

	case errors.Is(err, domain.ErrNotAuthenticatable):
		// The *reason* (pending, suspended, deactivated) is deliberately not
		// disclosed: it tells an attacker which accounts exist and which are
		// worth continuing to target.
		return apperr.Forbidden(apperr.CodeAccountNotActive, "This account may not sign in").
			WithCause(err)

	case errors.Is(err, domain.ErrVersionConflict):
		return apperr.Conflict(apperr.CodeUserVersionConflict,
			"The user was modified by another request; reload and try again").
			WithCause(err)

	case errors.Is(err, domain.ErrRoleNotFound):
		return apperr.Validation(apperr.CodeRoleNotFound, "One or more roles do not exist").
			WithDetails(apperr.FieldError{Field: "role_ids", Rule: "exists"}).
			WithCause(err)

	case errors.Is(err, domain.ErrInvalidPermission):
		return apperr.Validation(apperr.CodeValidation, "The permission is not valid").WithCause(err)

	case errors.Is(err, domain.ErrInvalidCredentials):
		// 401 with a single message for both "no such account" and "wrong
		// password". The handler also equalises the timing of the two paths,
		// because a response that is reliably faster for unknown addresses is
		// an account enumerator no matter what the body says.
		return apperr.Unauthorized(apperr.CodeInvalidCredentials,
			"The email address or password is incorrect").WithCause(err)

	case errors.Is(err, domain.ErrRefreshTokenReuse):
		// A distinct code, because this one is actionable: the client must
		// stop retrying and send the user back through login, and the
		// operator wants to be able to alert on it.
		return apperr.Unauthorized(apperr.CodeRefreshTokenReuse,
			"This session has been ended for security reasons; sign in again").
			WithCause(err)

	case errors.Is(err, domain.ErrRefreshTokenExpired):
		return apperr.Unauthorized(apperr.CodeExpiredToken,
			"The session has expired; sign in again").WithCause(err)

	case errors.Is(err, domain.ErrRefreshTokenNotFound),
		errors.Is(err, domain.ErrRefreshTokenInvalid):
		// Malformed and unknown collapse into one response. Distinguishing
		// them would confirm to an attacker that a guessed token had the
		// right shape.
		return apperr.Unauthorized(apperr.CodeInvalidToken,
			"The refresh token is not valid").WithCause(err)

	case errors.Is(err, domain.ErrPasswordHashing):
		// A malformed hash is our bug, not the caller's. It becomes a 500 with
		// the real cause in the logs.
		return apperr.Internal(err)

	default:
		// Anything unclassified is internal. This default is the important
		// one: an error we forgot to map must never leak its text to a client,
		// and must be loud in the logs so it gets mapped.
		return apperr.Internal(err)
	}
}
