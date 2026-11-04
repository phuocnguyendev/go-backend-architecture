// Package apptest provides hand-written fakes for the identity ports.
//
// Fakes, not mocks, and the choice is deliberate.
//
// A generated mock asserts on CALLS: "Save was invoked once with this
// argument". That couples the test to the handler's implementation, so
// reordering two lines or adding a lookup breaks tests that should not care.
// It also cannot catch the bugs that matter here — a mock happily accepts a
// user that violates uniqueness, because it has no state.
//
// These fakes implement the real behaviour: the in-memory repository enforces
// email uniqueness, honours optimistic locking and supports rollback. A test
// against them asserts on OUTCOMES — "after this command, the store holds a
// pending user and one event is queued" — which is what the use case actually
// promises.
//
// The whole file is under 300 lines, which is less than the configuration a
// mocking framework would need to express the same thing.
package apptest

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// ---------------------------------------------------------------- user repo

// UserRepository is an in-memory domain.UserRepository.
type UserRepository struct {
	users map[kernel.ID]domain.RehydrateUserParams

	// FailOnSave forces a persistence error, so a test can prove that the
	// transaction rolls back and no event is published.
	FailOnSave error
	SaveCalls  int
}

var _ domain.UserRepository = (*UserRepository)(nil)

func NewUserRepository() *UserRepository {
	return &UserRepository{users: map[kernel.ID]domain.RehydrateUserParams{}}
}

// Seed inserts a user directly, bypassing the use case, so a test can set up
// preconditions without going through CreateUser.
func (r *UserRepository) Seed(u *domain.User) {
	r.users[u.ID()] = toParams(u)
}

func (r *UserRepository) Count() int { return len(r.users) }

func (r *UserRepository) FindByID(_ context.Context, id kernel.ID) (*domain.User, error) {
	p, ok := r.users[id]
	if !ok || p.DeletedAt != nil {
		return nil, domain.ErrUserNotFound
	}
	return domain.RehydrateUser(p), nil
}

func (r *UserRepository) FindByEmail(_ context.Context, email domain.Email) (*domain.User, error) {
	for _, p := range r.users {
		if p.DeletedAt == nil && strings.EqualFold(p.Email, email.String()) {
			return domain.RehydrateUser(p), nil
		}
	}
	return nil, domain.ErrUserNotFound
}

func (r *UserRepository) ExistsByEmail(_ context.Context, email domain.Email, excludeID *kernel.ID) (bool, error) {
	for id, p := range r.users {
		if p.DeletedAt != nil {
			continue
		}
		if excludeID != nil && id == *excludeID {
			continue
		}
		if strings.EqualFold(p.Email, email.String()) {
			return true, nil
		}
	}
	return false, nil
}

func (r *UserRepository) Save(_ context.Context, user *domain.User) error {
	r.SaveCalls++
	if r.FailOnSave != nil {
		return r.FailOnSave
	}

	existing, found := r.users[user.ID()]

	// The uniqueness guarantee is modelled here, not just the lookup. Without
	// it the fake would accept a duplicate that the real partial unique index
	// rejects, and the test would pass against a system that cannot work.
	for id, p := range r.users {
		if id == user.ID() || p.DeletedAt != nil {
			continue
		}
		if strings.EqualFold(p.Email, user.Email().String()) {
			return domain.ErrEmailInUse
		}
	}

	next := 1
	if found {
		// Optimistic locking, modelled faithfully: a stale version is a
		// conflict rather than an overwrite.
		if existing.Version != user.Version() {
			return domain.ErrVersionConflict
		}
		next = existing.Version + 1
	}

	p := toParams(user)
	p.Version = next
	r.users[user.ID()] = p
	user.MarkPersisted(next)
	return nil
}

func (r *UserRepository) SoftDelete(ctx context.Context, user *domain.User) error {
	return r.Save(ctx, user)
}

func toParams(u *domain.User) domain.RehydrateUserParams {
	return domain.RehydrateUserParams{
		ID:              u.ID(),
		Email:           u.Email().String(),
		FullName:        u.FullName().String(),
		PasswordHash:    u.PasswordHash().String(),
		Status:          u.Status(),
		EmailVerifiedAt: u.EmailVerifiedAt(),
		LastLoginAt:     u.LastLoginAt(),
		FailedLogins:    u.FailedLogins(),
		RoleIDs:         u.RoleIDs(),
		Version:         u.Version(),
		CreatedAt:       u.CreatedAt(),
		UpdatedAt:       u.UpdatedAt(),
		DeletedAt:       u.DeletedAt(),
	}
}

func (r *UserRepository) snapshot() map[kernel.ID]domain.RehydrateUserParams {
	out := make(map[kernel.ID]domain.RehydrateUserParams, len(r.users))
	for k, v := range r.users {
		out[k] = v
	}
	return out
}

func (r *UserRepository) restore(s map[kernel.ID]domain.RehydrateUserParams) { r.users = s }

// ---------------------------------------------------------------- role repo

type RoleRepository struct {
	roles map[kernel.ID]*domain.Role

	// PermissionsByUser is what PermissionsForUser returns, keyed by user id.
	// Tests that care about the claims in an access token set it directly.
	PermissionsByUser map[kernel.ID][]domain.Permission
}

var _ domain.RoleRepository = (*RoleRepository)(nil)

func NewRoleRepository() *RoleRepository {
	return &RoleRepository{
		roles:             map[kernel.ID]*domain.Role{},
		PermissionsByUser: map[kernel.ID][]domain.Permission{},
	}
}

// AddRole registers a role and returns its id.
func (r *RoleRepository) AddRole(name string, perms ...string) kernel.ID {
	id := kernel.NewID()
	r.roles[id] = domain.RehydrateRole(id, name, "", perms, false, time.Now(), time.Now())
	return id
}

func (r *RoleRepository) FindByID(_ context.Context, id kernel.ID) (*domain.Role, error) {
	role, ok := r.roles[id]
	if !ok {
		return nil, domain.ErrRoleNotFound
	}
	return role, nil
}

// FindByIDs returns only the roles that exist, exactly as the SQL version
// does. The handler detects a missing role by comparing lengths, so the fake
// must not be more forgiving than the real thing.
func (r *RoleRepository) FindByIDs(_ context.Context, ids []kernel.ID) ([]*domain.Role, error) {
	out := make([]*domain.Role, 0, len(ids))
	for _, id := range ids {
		if role, ok := r.roles[id]; ok {
			out = append(out, role)
		}
	}
	return out, nil
}

func (r *RoleRepository) FindByName(_ context.Context, name string) (*domain.Role, error) {
	for _, role := range r.roles {
		if role.Name() == name {
			return role, nil
		}
	}
	return nil, domain.ErrRoleNotFound
}

// PermissionsForUser returns whatever the test scripted for that user.
//
// It is scripted rather than derived from the assigned roles because the real
// implementation is a three-table join, and a fake that reimplements the join
// would be testing the fake. The join itself is covered against a real
// database in the repository integration tests.
func (r *RoleRepository) PermissionsForUser(_ context.Context, id kernel.ID) ([]domain.Permission, error) {
	return r.PermissionsByUser[id], nil
}

// ------------------------------------------------------------------- hasher

// PasswordHasher produces a deterministic, obviously-fake hash.
//
// It must not run Argon2: at 64MB and three passes per call, a test suite that
// creates a few hundred users would take minutes and allocate gigabytes. The
// real algorithm is tested directly in the security package, which is where
// that cost belongs.
type PasswordHasher struct {
	FailOnHash error
	Calls      int

	// NeedsRehash makes Verify report an outdated hash, which is how the
	// transparent-rehash-on-login path is exercised without configuring two
	// different Argon2 parameter sets.
	NeedsRehash bool

	// DummyCalls counts timing-equalisation calls. The login tests assert on
	// it: "unknown address burns the same work as a wrong password" is a
	// security property, and the only way to check it cheaply is to check that
	// the call was made.
	DummyCalls int
}

var _ port.PasswordHasher = (*PasswordHasher)(nil)

func NewPasswordHasher() *PasswordHasher { return &PasswordHasher{} }

func (h *PasswordHasher) Hash(raw domain.RawPassword) (domain.PasswordHash, error) {
	h.Calls++
	if h.FailOnHash != nil {
		return domain.PasswordHash{}, h.FailOnHash
	}
	return domain.NewPasswordHash("$fake$v=1$" + raw.Expose())
}

func (h *PasswordHasher) Verify(stored domain.PasswordHash, candidate string) (bool, bool, error) {
	return stored.String() == "$fake$v=1$"+candidate, h.NeedsRehash, nil
}

func (h *PasswordHasher) DummyVerify() { h.DummyCalls++ }

// ------------------------------------------------------------ token issuer

// TokenIssuer mints inspectable, obviously-fake access tokens.
//
// The token is the claims, not a JWT. A test that wants to assert "the token
// carries the admin permission" should be able to read it without a signing
// key, and real JWT encoding is tested directly in the security package.
type TokenIssuer struct {
	TTL      time.Duration
	FailWith error

	// Issued records every claim set minted, in order.
	Issued []port.AccessTokenClaims
}

var _ port.TokenIssuer = (*TokenIssuer)(nil)

func NewTokenIssuer() *TokenIssuer { return &TokenIssuer{TTL: 15 * time.Minute} }

func (i *TokenIssuer) IssueAccessToken(c port.AccessTokenClaims) (string, error) {
	if i.FailWith != nil {
		return "", i.FailWith
	}
	i.Issued = append(i.Issued, c)
	return "fake-access-token-" + c.UserID.String(), nil
}

func (i *TokenIssuer) ParseAccessToken(string) (port.AccessTokenClaims, error) {
	if len(i.Issued) == 0 {
		return port.AccessTokenClaims{}, errors.New("no token issued")
	}
	return i.Issued[len(i.Issued)-1], nil
}

func (i *TokenIssuer) AccessTokenTTL() time.Duration { return i.TTL }

// LastIssued is the assertion helper most tests want.
func (i *TokenIssuer) LastIssued() port.AccessTokenClaims {
	if len(i.Issued) == 0 {
		return port.AccessTokenClaims{}
	}
	return i.Issued[len(i.Issued)-1]
}

// ------------------------------------------------------- refresh token repo

// RefreshTokenRepository is an in-memory session store.
//
// It models the two behaviours the handlers actually depend on, and that a
// call-asserting mock would not: a family is revoked as a unit, and Rotate
// refuses to consume a token that is already revoked. That second one is the
// race that makes reuse detection work, so a fake that ignored it would let a
// broken handler pass.
type RefreshTokenRepository struct {
	tokens map[string]*domain.RefreshToken

	FailOnCreate error
	// FailOnRotate simulates the repository detecting a concurrent consumer:
	// the real one returns ErrRefreshTokenReuse when its conditional UPDATE
	// matches zero rows.
	FailOnRotate error

	// RevokedFamilies records every family revocation, in order.
	//
	// Recorded rather than inferred from the token map, because the map holds
	// the same *domain.RefreshToken pointers the handler mutates — so an
	// in-memory Rotate that was rolled back still leaves the object looking
	// revoked. The only way to tell "the session was deliberately ended" from
	// "an object was mutated and discarded" is to observe the write.
	RevokedFamilies []kernel.ID
}

var _ domain.RefreshTokenRepository = (*RefreshTokenRepository)(nil)

func NewRefreshTokenRepository() *RefreshTokenRepository {
	return &RefreshTokenRepository{tokens: map[string]*domain.RefreshToken{}}
}

func key(h domain.RefreshTokenHash) string { return string(h.Bytes()) }

func (r *RefreshTokenRepository) FindByHash(_ context.Context, h domain.RefreshTokenHash) (*domain.RefreshToken, error) {
	t, ok := r.tokens[key(h)]
	if !ok {
		return nil, domain.ErrRefreshTokenNotFound
	}
	return t, nil
}

func (r *RefreshTokenRepository) Create(_ context.Context, t *domain.RefreshToken) error {
	if r.FailOnCreate != nil {
		return r.FailOnCreate
	}
	r.tokens[key(t.Hash())] = t
	return nil
}

func (r *RefreshTokenRepository) Rotate(_ context.Context, consumed, successor *domain.RefreshToken) error {
	if r.FailOnRotate != nil {
		return r.FailOnRotate
	}
	// The conditional update the real repository performs. Without it a
	// handler that rotated an already-consumed token would pass its tests and
	// then fail to detect reuse in production.
	stored, ok := r.tokens[key(consumed.Hash())]
	if !ok {
		return domain.ErrRefreshTokenNotFound
	}
	if stored.IsRevoked() && stored != consumed {
		return domain.ErrRefreshTokenReuse
	}
	r.tokens[key(consumed.Hash())] = consumed
	r.tokens[key(successor.Hash())] = successor
	return nil
}

func (r *RefreshTokenRepository) RevokeFamily(_ context.Context, familyID kernel.ID, now time.Time) error {
	r.RevokedFamilies = append(r.RevokedFamilies, familyID)
	for _, t := range r.tokens {
		if t.FamilyID() == familyID {
			t.Revoke(now)
		}
	}
	return nil
}

// FamilyRevoked reports whether this session was deliberately ended.
func (r *RefreshTokenRepository) FamilyRevoked(id kernel.ID) bool {
	for _, got := range r.RevokedFamilies {
		if got == id {
			return true
		}
	}
	return false
}

// Live counts tokens that have neither been revoked nor expired.
func (r *RefreshTokenRepository) Live(now time.Time) int {
	n := 0
	for _, t := range r.tokens {
		if t.EnsureUsable(now) == nil {
			n++
		}
	}
	return n
}

func (r *RefreshTokenRepository) snapshot() map[string]*domain.RefreshToken {
	out := make(map[string]*domain.RefreshToken, len(r.tokens))
	for k, v := range r.tokens {
		out[k] = v
	}
	return out
}

func (r *RefreshTokenRepository) restore(s map[string]*domain.RefreshToken) { r.tokens = s }

// -------------------------------------------------------------------- clock

// Clock returns a fixed time so every assertion on a timestamp is exact.
func Clock(t time.Time) port.Clock { return port.FixedClock{T: t} }

// ------------------------------------------------------------------- outbox

// Outbox records appended events.
type Outbox struct {
	Events []kernel.DomainEvent

	// FailOnAppend proves the transaction is real: if appending fails, the
	// user must not be persisted either.
	FailOnAppend error
}

var _ port.Outbox = (*Outbox)(nil)

func NewOutbox() *Outbox { return &Outbox{} }

func (o *Outbox) Append(_ context.Context, events []kernel.DomainEvent) error {
	if o.FailOnAppend != nil {
		return o.FailOnAppend
	}
	o.Events = append(o.Events, events...)
	return nil
}

// EventNames is the assertion helper most tests actually want.
func (o *Outbox) EventNames() []string {
	out := make([]string, 0, len(o.Events))
	for _, e := range o.Events {
		out = append(out, e.EventName())
	}
	return out
}

func (o *Outbox) snapshot() []kernel.DomainEvent {
	out := make([]kernel.DomainEvent, len(o.Events))
	copy(out, o.Events)
	return out
}

func (o *Outbox) restore(s []kernel.DomainEvent) { o.Events = s }

// ------------------------------------------------------------------- tx mgr

// TxManager models rollback.
//
// A no-op transaction manager would let every "the command failed, so nothing
// was written" test pass vacuously — including against a handler that forgot
// to open a transaction at all. This one snapshots the stores and restores
// them on error, so those assertions mean something.
type TxManager struct {
	users  *UserRepository
	outbox *Outbox
	tokens *RefreshTokenRepository

	Commits   int
	Rollbacks int
}

var _ transaction.Manager = (*TxManager)(nil)

func NewTxManager(users *UserRepository, outbox *Outbox) *TxManager {
	return &TxManager{users: users, outbox: outbox}
}

// Tracking adds the session store to the rollback set.
//
// It is opt-in rather than a constructor argument so the many existing tests
// that have no sessions do not have to construct one. A login test that did
// not call this would still pass its happy path, but "the transaction failed,
// so no session was created" would pass vacuously — which is why the login
// tests call it.
func (m *TxManager) Tracking(tokens *RefreshTokenRepository) *TxManager {
	m.tokens = tokens
	return m
}

func (m *TxManager) Do(ctx context.Context, fn func(ctx context.Context) error) error {
	userSnap := m.users.snapshot()
	outboxSnap := m.outbox.snapshot()
	var tokenSnap map[string]*domain.RefreshToken
	if m.tokens != nil {
		tokenSnap = m.tokens.snapshot()
	}

	if err := fn(ctx); err != nil {
		m.users.restore(userSnap)
		m.outbox.restore(outboxSnap)
		if m.tokens != nil {
			m.tokens.restore(tokenSnap)
		}
		m.Rollbacks++
		return err
	}
	m.Commits++
	return nil
}

// --------------------------------------------------------------- read store

// UserReadStore is a scripted port.UserReadStore for query-handler tests.
//
// Unlike the write-side fake it holds no logic, because there is none to
// model: a read store's behaviour IS its SQL, and SQL is verified against a
// real PostgreSQL in the integration tests. What the query handler adds —
// limit clamping, the limit+1 trick, cursor derivation, input rejection — is
// what these tests check.
type UserReadStore struct {
	Detail     dto.UserDetail
	DetailErr  error
	Items      []dto.UserListItem
	ListErr    error
	Results    []dto.SearchResult
	SearchErr  error
	LastFilter port.ListUsersFilter
	LastLimit  int
	LastOffset int
}

var _ port.UserReadStore = (*UserReadStore)(nil)

func NewUserReadStore() *UserReadStore { return &UserReadStore{} }

func (s *UserReadStore) GetByID(_ context.Context, _ kernel.ID) (dto.UserDetail, error) {
	if s.DetailErr != nil {
		return dto.UserDetail{}, s.DetailErr
	}
	return s.Detail, nil
}

func (s *UserReadStore) List(_ context.Context, f port.ListUsersFilter) ([]dto.UserListItem, error) {
	s.LastFilter = f
	if s.ListErr != nil {
		return nil, s.ListErr
	}
	// Honour the requested limit the way real SQL would, so the handler's
	// limit+1 behaviour is observable.
	if f.Page.Limit > 0 && len(s.Items) > f.Page.Limit {
		return s.Items[:f.Page.Limit], nil
	}
	return s.Items, nil
}

func (s *UserReadStore) Search(_ context.Context, _ string, limit, offset int) ([]dto.SearchResult, error) {
	s.LastLimit, s.LastOffset = limit, offset
	if s.SearchErr != nil {
		return nil, s.SearchErr
	}
	return s.Results, nil
}

func (s *UserReadStore) CountByStatus(_ context.Context) (map[string]int64, error) {
	return map[string]int64{}, nil
}

// ErrBoom is a generic infrastructure failure for tests that only care that
// something went wrong.
var ErrBoom = errors.New("boom")

// -------------------------------------------------------------- read cache

// UserCache records which users were evicted.
//
// Recording rather than no-op, because "the write committed but the cache was
// never evicted" is a bug class that produces the single most-reported symptom
// in any admin UI: save a record, land back on its page, see the old values.
// A nil or silent invalidator would let that regression through unnoticed.
type UserCache struct {
	Invalidated []kernel.ID
}

var _ port.UserCache = (*UserCache)(nil)

func NewUserCache() *UserCache { return &UserCache{} }

func (c *UserCache) InvalidateUser(_ context.Context, id kernel.ID) {
	c.Invalidated = append(c.Invalidated, id)
}

// Evicted reports whether this user was invalidated.
func (c *UserCache) Evicted(id kernel.ID) bool {
	for _, got := range c.Invalidated {
		if got == id {
			return true
		}
	}
	return false
}
