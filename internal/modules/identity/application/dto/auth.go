package dto

// AuthResult is what a successful login or refresh returns.
//
// The field names follow RFC 6749 (access_token, token_type, expires_in) even
// though this is not an OAuth server. Every HTTP client library, mobile SDK
// and API console already knows that vocabulary, and inventing a private one
// buys nothing.
type AuthResult struct {
	AccessToken string `json:"access_token"`

	// RefreshToken is the plaintext opaque token. This struct is the only
	// place in the system where it exists after it is minted: it is never
	// stored (the table holds a SHA-256), never logged and never cached.
	RefreshToken string `json:"refresh_token"`

	// TokenType is always "Bearer". It is returned anyway so clients can build
	// the Authorization header from the response rather than hard-coding it.
	TokenType string `json:"token_type"`

	// ExpiresIn is the ACCESS token's remaining life in seconds, not the
	// refresh token's. A client uses it to schedule a refresh before the call
	// that would otherwise fail with a 401.
	ExpiresIn int `json:"expires_in"`

	// User is included so a freshly logged-in client can render its header
	// without a second round trip on the critical path of every app start.
	User UserDetail `json:"user"`
}
