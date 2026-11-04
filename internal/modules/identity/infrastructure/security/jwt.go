package security

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// JWTIssuer mints and verifies access tokens.
//
// Access tokens are JWTs because they are verified on every request and a
// signature check beats a database round trip. Refresh tokens are NOT JWTs —
// they are opaque random values in a table — because a refresh token must be
// revocable, and a JWT cannot be revoked without a blocklist that costs the
// database lookup the JWT was supposed to avoid.
//
// HS256 is used here because one service both issues and verifies. The moment
// a second service needs to verify these tokens, move to RS256/ES256 and
// publish a JWKS: with HS256 every verifier needs the signing secret, which
// means every verifier can also mint tokens.
type JWTIssuer struct {
	secret   []byte
	issuer   string
	audience string
	ttl      time.Duration
}

var _ port.TokenIssuer = (*JWTIssuer)(nil)

func NewJWTIssuer(c config.Auth) *JWTIssuer {
	return &JWTIssuer{
		secret:   []byte(c.JWTSecret.Reveal()),
		issuer:   c.Issuer,
		audience: c.Audience,
		ttl:      c.AccessTokenTTL,
	}
}

func (j *JWTIssuer) AccessTokenTTL() time.Duration { return j.ttl }

// accessClaims is the wire shape.
//
// Permissions are embedded so the authorization middleware needs no database
// round trip on the hot path. The cost is that a revoked permission stays
// effective until the token expires, which is precisely why the TTL is
// fifteen minutes and not twelve hours. That is the trade; there is no
// arrangement that avoids it.
type accessClaims struct {
	jwt.RegisteredClaims
	Email       string   `json:"email"`
	Roles       []string `json:"roles,omitempty"`
	Permissions []string `json:"perms,omitempty"`
}

func (j *JWTIssuer) IssueAccessToken(c port.AccessTokenClaims) (string, error) {
	claims := accessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   c.UserID.String(),
			Issuer:    j.issuer,
			Audience:  jwt.ClaimStrings{j.audience},
			IssuedAt:  jwt.NewNumericDate(c.IssuedAt),
			ExpiresAt: jwt.NewNumericDate(c.ExpiresAt),
			// NotBefore guards against a token being usable before it was
			// meant to be, which matters if issuance is ever backdated.
			NotBefore: jwt.NewNumericDate(c.IssuedAt),
			// jti identifies this specific token. It is what a future
			// "revoke one session" feature keys on, and what makes a replayed
			// token identifiable in the logs.
			ID: c.TokenID,
		},
		Email:       c.Email,
		Roles:       c.Roles,
		Permissions: c.Permissions,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(j.secret)
	if err != nil {
		return "", fmt.Errorf("sign access token: %w", err)
	}
	return signed, nil
}

// ParseAccessToken validates signature, algorithm, expiry, issuer and
// audience.
func (j *JWTIssuer) ParseAccessToken(raw string) (port.AccessTokenClaims, error) {
	var zero port.AccessTokenClaims

	parsed, err := jwt.ParseWithClaims(raw, &accessClaims{},
		func(t *jwt.Token) (any, error) {
			// Pin the algorithm. Without this check an attacker supplies
			// `alg: none` or swaps HS256 for RS256 and signs with our public
			// key — the two classic JWT forgeries, both of which work against
			// a verifier that trusts the header.
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method %v", t.Header["alg"])
			}
			return j.secret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(j.issuer),
		jwt.WithAudience(j.audience),
		// A small leeway absorbs clock skew between instances. Without it,
		// a token minted on a host running 2s fast is rejected by its
		// neighbour for the first two seconds of its life.
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil {
		// Expiry is distinguished from every other failure because a client
		// can act on it: refresh and retry. Everything else — bad signature,
		// wrong issuer, malformed — collapses into one indistinguishable
		// error, so an attacker learns nothing about which check caught them.
		if errors.Is(err, jwt.ErrTokenExpired) {
			return zero, apperr.Unauthorized(apperr.CodeExpiredToken, "The access token has expired")
		}
		return zero, apperr.Unauthorized(apperr.CodeInvalidToken, "The access token is not valid").
			WithCause(err)
	}

	claims, ok := parsed.Claims.(*accessClaims)
	if !ok || !parsed.Valid {
		return zero, apperr.Unauthorized(apperr.CodeInvalidToken, "The access token is not valid")
	}

	userID, err := kernel.ParseID(claims.Subject)
	if err != nil {
		return zero, apperr.Unauthorized(apperr.CodeInvalidToken, "The access token is not valid").
			WithCause(err)
	}

	out := port.AccessTokenClaims{
		UserID:      userID,
		Email:       claims.Email,
		Roles:       claims.Roles,
		Permissions: claims.Permissions,
		TokenID:     claims.ID,
	}
	if claims.IssuedAt != nil {
		out.IssuedAt = claims.IssuedAt.Time
	}
	if claims.ExpiresAt != nil {
		out.ExpiresAt = claims.ExpiresAt.Time
	}
	return out, nil
}
