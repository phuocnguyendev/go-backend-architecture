// Package api_test exercises the HTTP surface end to end.
//
// These are the only tests in the repository that run the real router, the
// real middleware chain, the real repositories and a real PostgreSQL in one
// process. That combination is what they exist for: everything below is
// already covered by faster tests, and what is left is precisely the wiring
// those tests cannot see.
//
// Concretely, these catch what unit tests structurally cannot:
//
//   - a route registered without its auth middleware (the 401 that never
//     arrives)
//   - a permission required on the wrong endpoint
//   - an error that maps to the wrong status once it has passed through
//     three layers of translation
//   - a response envelope that does not match what clients were promised
//   - a refresh-token rotation whose reuse detection depends on a conditional
//     UPDATE that only a real database performs
//
// They need Docker. Without it they fail rather than skip, because a green
// build with zero integration coverage is the worst possible outcome: silent
// and reassuring.
package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/bootstrap"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/infrastructure/persistence"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/infrastructure/security"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/cache"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/telemetry"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
	"github.com/phuocnguyendev/go-backend-architecture/test/containers"
)

var now = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

// testPassword satisfies the default policy, so the create-user endpoint
// accepts it and login can then use it.
const testPassword = "CorrectHorse7Battery"

type api struct {
	t      *testing.T
	router *gin.Engine
	db     *gorm.DB
	auth   config.Auth
}

func setup(t *testing.T) *api {
	t.Helper()

	db := containers.Postgres(t)
	containers.Reset(t, db)

	cfg := testConfig(t)

	// A hand-built Container rather than bootstrap.NewContainer: the real one
	// dials Redis and initialises telemetry, neither of which this suite
	// needs. Everything the router actually touches is here and is real.
	c := &bootstrap.Container{
		Config:  cfg,
		Logger:  zerolog.Nop(),
		DB:      db,
		Cache:   disabledCache(t),
		Tx:      database.NewTxManager(db),
		Metrics: telemetry.NewMetrics("test"),
	}

	router, err := bootstrap.NewRouter(c, bootstrap.Modules(c)...)
	require.NoError(t, err, "the router must build; a route conflict surfaces here")

	return &api{t: t, router: router, db: db, auth: cfg.Auth}
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		App: config.App{
			Name:        "test",
			Environment: config.EnvLocal,
			Version:     "test",
		},
		HTTP: config.HTTP{MaxBodyBytes: 1 << 20},
		Auth: config.Auth{
			// 32+ bytes, as Validate() requires: an HS256 key shorter than
			// its digest weakens the signature it is there to provide.
			JWTSecret:       config.NewSecret("test-signing-key-at-least-32-bytes-long"),
			Issuer:          "backend-test",
			Audience:        "backend-api-test",
			AccessTokenTTL:  15 * time.Minute,
			RefreshTokenTTL: 720 * time.Hour,

			// Deliberately weak Argon2 parameters. The algorithm's correctness
			// is tested in the security package; here it is pure overhead, and
			// 64MB per seeded user would make this suite take minutes.
			Argon2Memory:      8192,
			Argon2Iterations:  1,
			Argon2Parallelism: 1,
			Argon2SaltLength:  16,
			Argon2KeyLength:   32,

			MinPasswordLength: 12,
			MaxPasswordLength: 128,
		},
		// Rate limiting is exercised against its own fake in
		// platform/middleware. Leaving it off here keeps a test that logs in
		// six times from failing for the wrong reason.
		RateLimit: config.RateLimit{Enabled: false},
	}
}

func disabledCache(t *testing.T) *cache.Client {
	t.Helper()
	c, err := cache.Open(context.Background(), config.Redis{Enabled: false}, zerolog.Nop())
	require.NoError(t, err)
	return c
}

// ------------------------------------------------------------------ seeding

// seedUser inserts an active user who can sign in with testPassword.
//
// It goes through the real repository and the real hasher rather than an
// INSERT, so the row is exactly what the application would have written —
// including the Argon2 encoding that login will have to verify against.
func (a *api) seedUser(email, fullName string, roleNames ...string) kernel.ID {
	a.t.Helper()
	return a.seedUserWith(email, fullName, true, roleNames...)
}

// seedPendingUser creates a user who has not verified their email and
// therefore may not sign in.
func (a *api) seedPendingUser(email, fullName string) kernel.ID {
	a.t.Helper()
	return a.seedUserWith(email, fullName, false)
}

func (a *api) seedUserWith(email, fullName string, active bool, roleNames ...string) kernel.ID {
	a.t.Helper()

	hasher := security.NewArgon2Hasher(security.Argon2ParamsFromConfig(a.auth))
	raw, err := domain.NewRawPassword(testPassword, domain.DefaultPasswordPolicy())
	require.NoError(a.t, err)
	hash, err := hasher.Hash(raw)
	require.NoError(a.t, err)

	user, err := domain.NewUser(kernel.NewID(), domain.MustEmail(email),
		mustFullName(a.t, fullName), hash, now)
	require.NoError(a.t, err)
	if active {
		require.NoError(a.t, user.Activate(now))
	}

	if len(roleNames) > 0 {
		ids := make([]kernel.ID, 0, len(roleNames))
		for _, name := range roleNames {
			ids = append(ids, uuidMust(a.t, containers.SeededRoleID(a.t, a.db, name)))
		}
		require.NoError(a.t, user.AssignRoles(ids, now))
	}

	users := persistence.NewUserRepository(a.db)
	tx := database.NewTxManager(a.db)
	require.NoError(a.t, tx.Do(context.Background(), func(ctx context.Context) error {
		return users.Save(ctx, user)
	}))

	return user.ID()
}

func mustFullName(t *testing.T, s string) domain.FullName {
	t.Helper()
	n, err := domain.NewFullName(s)
	require.NoError(t, err)
	return n
}

func uuidMust(t *testing.T, s string) kernel.ID {
	t.Helper()
	id, err := kernel.ParseID(s)
	require.NoError(t, err)
	return id
}

// ------------------------------------------------------------------ requests

type response struct {
	*httptest.ResponseRecorder
	t *testing.T
}

// do issues a request against the real router.
//
// token is sent as a bearer credential when non-empty. Passing "" is how a
// test asserts that an endpoint is actually protected — which is the single
// most valuable thing this suite checks, because a missing middleware is
// invisible to every other kind of test.
func (a *api) do(method, path, token string, body any) *response {
	a.t.Helper()

	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(a.t, err)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}

	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	// httptest.NewRequest sets no User-Agent. Without one the session audit
	// column is NULL, which is correct behaviour but makes the audit
	// assertions test nothing.
	req.Header.Set("User-Agent", "integration-test/1.0")
	req.RemoteAddr = "203.0.113.7:40000"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	w := httptest.NewRecorder()
	a.router.ServeHTTP(w, req)
	return &response{ResponseRecorder: w, t: a.t}
}

// raw sends a body that is not valid JSON, for the malformed-payload cases.
func (a *api) raw(method, path, token, body string) *response {
	a.t.Helper()

	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "integration-test/1.0")
	req.RemoteAddr = "203.0.113.7:40000"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	w := httptest.NewRecorder()
	a.router.ServeHTTP(w, req)
	return &response{ResponseRecorder: w, t: a.t}
}

// ----------------------------------------------------------------- responses

type errorBody struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
		Details   []struct {
			Field string `json:"field"`
			Rule  string `json:"rule"`
		} `json:"details"`
	} `json:"error"`
}

// decode unmarshals the `data` member of a success envelope.
func (r *response) decode(dst any) {
	r.t.Helper()
	var env struct {
		Data json.RawMessage `json:"data"`
		Meta *struct {
			Limit      int    `json:"limit"`
			NextCursor string `json:"next_cursor"`
			HasMore    bool   `json:"has_more"`
		} `json:"meta"`
	}
	require.NoError(r.t, json.Unmarshal(r.Body.Bytes(), &env),
		"response was not an envelope: %s", r.Body.String())
	require.NoError(r.t, json.Unmarshal(env.Data, dst))
}

// meta returns the pagination block of a collection response.
func (r *response) meta() struct {
	Limit      int    `json:"limit"`
	NextCursor string `json:"next_cursor"`
	HasMore    bool   `json:"has_more"`
} {
	r.t.Helper()
	var env struct {
		Meta struct {
			Limit      int    `json:"limit"`
			NextCursor string `json:"next_cursor"`
			HasMore    bool   `json:"has_more"`
		} `json:"meta"`
	}
	require.NoError(r.t, json.Unmarshal(r.Body.Bytes(), &env))
	return env.Meta
}

// requireError asserts the status and the stable error code a client branches
// on. The message is deliberately not asserted: it is for humans and may
// change, and a test that pins it turns copy edits into build failures.
func (r *response) requireError(status int, code string) errorBody {
	r.t.Helper()
	require.Equal(r.t, status, r.Code, "body: %s", r.Body.String())

	var body errorBody
	require.NoError(r.t, json.Unmarshal(r.Body.Bytes(), &body),
		"an error response must use the standard envelope: %s", r.Body.String())
	require.Equal(r.t, code, body.Error.Code, "body: %s", r.Body.String())

	// Every error carries the correlation id, so a user can quote it in a
	// support ticket and an engineer can find the exact request.
	require.NotEmpty(r.t, body.Error.RequestID)
	return body
}

func (r *response) requireStatus(status int) *response {
	r.t.Helper()
	require.Equal(r.t, status, r.Code, "body: %s", r.Body.String())
	return r
}

// ---------------------------------------------------------------- shortcuts

type authResult struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	User         struct {
		ID    kernel.ID `json:"id"`
		Email string    `json:"email"`
		Roles []string  `json:"roles"`
	} `json:"user"`
}

type userDetail struct {
	ID            kernel.ID `json:"id"`
	Email         string    `json:"email"`
	FullName      string    `json:"full_name"`
	Status        string    `json:"status"`
	EmailVerified bool      `json:"email_verified"`
	Roles         []string  `json:"roles"`
}

type userListItem struct {
	ID        kernel.ID `json:"id"`
	Email     string    `json:"email"`
	FullName  string    `json:"full_name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// login performs a real sign-in and returns the session.
func (a *api) login(email string) authResult {
	a.t.Helper()
	r := a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email":    email,
		"password": testPassword,
	}).requireStatus(http.StatusOK)

	var res authResult
	r.decode(&res)
	return res
}

// adminToken seeds an administrator and returns an access token holding every
// permission, via the role seeded by migration 000002.
func (a *api) adminToken() string {
	a.t.Helper()
	a.seedUser("admin@example.com", "Admin Person", "admin")
	return a.login("admin@example.com").AccessToken
}
