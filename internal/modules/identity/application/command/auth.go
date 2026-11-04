package command

import (
	"context"
	"errors"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// maxVersionRetries bounds the optimistic-locking retry on login bookkeeping.
//
// Login writes to the user row — last_login_at, failed_logins — and those
// writes assert the version that was read. Two sign-ins for the same account
// at the same moment therefore collide, and that is not a rare event: shared
// service accounts, a mobile app retrying on a flaky network and load tests
// all produce it. Without a retry the loser gets a 409 on a perfectly valid
// password, which is indefensible.
//
// Three attempts, and then the request fails. It deliberately does not fall
// back to "skip the bookkeeping and log the user in anyway": the failed-login
// counter is what enforces lockout, and an attacker who could make it conflict
// on demand would have a way to brute force without ever being counted.
const maxVersionRetries = 3

// withVersionRetry re-runs the whole transaction on a lost-update race.
//
// The callback must re-read the aggregate on every attempt — retrying with a
// stale object would conflict again forever. Only ErrVersionConflict is
// retried; every other error is returned at once, because retrying a genuine
// failure just multiplies it.
func withVersionRetry(ctx context.Context, tx transaction.Manager, fn func(ctx context.Context) error) error {
	var err error
	for attempt := 0; attempt < maxVersionRetries; attempt++ {
		err = tx.Do(ctx, fn)
		if !errors.Is(err, domain.ErrVersionConflict) {
			return err
		}
	}
	return err
}

// sessionFactory is the part of session minting that login and refresh share.
//
// It is a plain embedded struct rather than a service with its own interface:
// it has two consumers in the same package and no reason to be substituted.
// Giving it a port would be an abstraction with exactly one implementation,
// which is the kind of ceremony this codebase avoids on purpose.
type sessionFactory struct {
	roles      domain.RoleRepository
	issuer     port.TokenIssuer
	refreshTTL time.Duration
}

// principal resolves the role names and effective permissions that go into the
// access token.
//
// Both are embedded in the token so that the common question — "may this
// request do this?" — costs no database round trip. The price is that a
// revoked role stays effective until the token expires, which is precisely why
// the access-token TTL is minutes. Raising that TTL silently widens this
// window; the config validator refuses anything above an hour for that reason.
func (f sessionFactory) principal(ctx context.Context, user *domain.User) (roleNames, permissions []string, err error) {
	roles, err := f.roles.FindByIDs(ctx, user.RoleIDs())
	if err != nil {
		return nil, nil, err
	}
	roleNames = make([]string, 0, len(roles))
	for _, r := range roles {
		roleNames = append(roleNames, r.Name())
	}

	perms, err := f.roles.PermissionsForUser(ctx, user.ID())
	if err != nil {
		return nil, nil, err
	}
	permissions = make([]string, 0, len(perms))
	for _, p := range perms {
		permissions = append(permissions, p.String())
	}

	return roleNames, permissions, nil
}

// issueAccess mints the signed access token.
func (f sessionFactory) issueAccess(
	user *domain.User,
	roleNames, permissions []string,
	now time.Time,
) (string, error) {
	return f.issuer.IssueAccessToken(port.AccessTokenClaims{
		UserID:      user.ID(),
		Email:       user.Email().String(),
		Roles:       roleNames,
		Permissions: permissions,
		IssuedAt:    now,
		ExpiresAt:   now.Add(f.issuer.AccessTokenTTL()),
		// A fresh jti per token. Nothing consumes it yet; it is what a future
		// "revoke this one token" feature would key on, and backfilling it
		// into tokens already in the wild would be impossible.
		TokenID: kernel.NewID().String(),
	})
}

// result assembles the response.
//
// ExpiresIn describes the ACCESS token. Clients consistently get this wrong
// when an API returns the refresh lifetime here, and then schedule their
// refresh thirty days out and 401 on every call after fifteen minutes.
func (f sessionFactory) result(
	user *domain.User,
	roleNames []string,
	accessToken string,
	refresh domain.RefreshTokenValue,
) dto.AuthResult {
	return dto.AuthResult{
		AccessToken:  accessToken,
		RefreshToken: refresh.Expose(),
		TokenType:    "Bearer",
		ExpiresIn:    int(f.issuer.AccessTokenTTL().Seconds()),
		User:         toDetailDTO(user, roleNames),
	}
}
