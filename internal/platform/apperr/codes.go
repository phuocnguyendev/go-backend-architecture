package apperr

// Error codes are the public, versioned contract between the API and its
// clients. They live in one file so the OpenAPI document and the client SDKs
// have a single source of truth, and so a reviewer can see every failure the
// API can produce without reading the whole codebase.
//
// Rules:
//   - SCREAMING_SNAKE_CASE, prefixed by the owning concept.
//   - Never reuse a code for a different meaning.
//   - Never delete a code without a major API version bump.
const (
	// Cross-cutting.
	CodeInternal       = "INTERNAL_ERROR"
	CodeValidation     = "VALIDATION_FAILED"
	CodeMalformedBody  = "MALFORMED_REQUEST_BODY"
	CodeInvalidCursor  = "INVALID_CURSOR"
	CodeInvalidSort    = "INVALID_SORT_FIELD"
	CodeNotFound       = "RESOURCE_NOT_FOUND"
	CodeRateLimited    = "RATE_LIMIT_EXCEEDED"
	CodeUnavailable    = "SERVICE_UNAVAILABLE"
	CodeIdempotencyKey = "IDEMPOTENCY_KEY_REUSED"

	// Authentication / authorization.
	CodeUnauthenticated    = "UNAUTHENTICATED"
	CodeInvalidToken       = "INVALID_TOKEN"
	CodeExpiredToken       = "TOKEN_EXPIRED"
	CodeInvalidCredentials = "INVALID_CREDENTIALS"
	CodeRefreshTokenReuse  = "REFRESH_TOKEN_REUSED"
	CodePermissionDenied   = "PERMISSION_DENIED"
	CodeAccountNotActive   = "ACCOUNT_NOT_ACTIVE"
	CodeAccountLocked      = "ACCOUNT_TEMPORARILY_LOCKED"

	// Identity module.
	CodeUserNotFound        = "USER_NOT_FOUND"
	CodeUserEmailTaken      = "USER_EMAIL_TAKEN"
	CodeUserInvalidEmail    = "USER_INVALID_EMAIL"
	CodeUserInvalidName     = "USER_INVALID_FULL_NAME"
	CodeUserWeakPassword    = "USER_WEAK_PASSWORD"
	CodeUserInvalidState    = "USER_INVALID_STATE_TRANSITION"
	CodeUserVersionConflict = "USER_VERSION_CONFLICT"
	CodeRoleNotFound        = "ROLE_NOT_FOUND"
)
