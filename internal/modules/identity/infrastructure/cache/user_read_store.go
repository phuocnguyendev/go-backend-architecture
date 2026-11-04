// Package cache decorates the identity read store with Redis.
//
// It is a decorator rather than caching inside the SQL read store, so that
// the read store stays a thing you can reason about as pure SQL and the cache
// stays a thing you can switch off by changing one line of wiring. The
// application layer sees only port.UserReadStore and cannot tell which it
// got — which is also what lets every query test run without Redis.
package cache

import (
	"context"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	platformcache "github.com/phuocnguyendev/go-backend-architecture/internal/platform/cache"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// DefaultTTL is the backstop, not the primary mechanism.
//
// Writes evict explicitly, so the TTL only has to cover the cases eviction
// misses: a Redis hiccup during the eviction, a row changed by a migration or
// by hand, and the gap between commit and evict. Minutes is the right order of
// magnitude — long enough that the cache does real work on a hot record, short
// enough that an eviction that went missing is a curiosity rather than an
// incident.
const DefaultTTL = 5 * time.Minute

// countsTTL is much shorter. The status breakdown is a dashboard number: it is
// expensive to compute, nobody makes a decision on its last thirty seconds,
// and nothing invalidates it explicitly because every user write would have
// to.
const countsTTL = 30 * time.Second

// keyPrefix carries a schema version.
//
// Bumping v1 to v2 when the DTO shape changes retires every old entry at once.
// Without it, a deploy that adds a field means every cached record decodes
// into a struct with that field zeroed — which the platform cache would only
// notice if decoding failed outright, and adding a field does not make it
// fail.
const (
	keyPrefix = "identity:user:v1:"
	countsKey = "identity:user-counts:v1"
)

// UserReadStore caches the single-user projection and the status counts.
//
// What it deliberately does NOT cache, and why:
//
//   - List. The key would have to include the cursor, the sort, the status
//     filter, the search term and both date bounds. That is effectively
//     unbounded cardinality against a near-zero hit rate — every client is on
//     a different page — and invalidating it would mean evicting every list
//     key on every user write. The keyset query it replaces is already an
//     index-only scan; there is nothing here worth buying.
//   - Search. Same cardinality problem, and the results are ranked by a
//     similarity score that shifts as data changes, so a cached page is stale
//     in a way the client cannot detect.
//
// Caching is an optimisation. Caching the things that are already fast, at the
// cost of an invalidation story nobody can hold in their head, is how a cache
// turns into a source of bugs instead of a source of speed.
type UserReadStore struct {
	next   port.UserReadStore
	client *platformcache.Client
	ttl    time.Duration
}

var (
	_ port.UserReadStore = (*UserReadStore)(nil)
	_ port.UserCache     = (*UserReadStore)(nil)
)

// NewUserReadStore wraps a read store. A disabled client makes every helper a
// no-op, so the decorator stays harmless rather than needing to be unwired.
func NewUserReadStore(next port.UserReadStore, client *platformcache.Client, ttl time.Duration) *UserReadStore {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &UserReadStore{next: next, client: client, ttl: ttl}
}

func detailKey(id kernel.ID) string { return keyPrefix + id.String() }

// GetByID serves from Redis when it can.
//
// This is the read worth caching: it is the only one with a bounded key space
// (one per user), the only one a client hits repeatedly for the same key
// (every page load of a profile), and the only one with an invalidation rule
// simple enough to state in a sentence.
func (s *UserReadStore) GetByID(ctx context.Context, id kernel.ID) (dto.UserDetail, error) {
	if cached, err := platformcache.Get[dto.UserDetail](ctx, s.client, detailKey(id)); err == nil {
		return cached, nil
	}

	user, err := s.next.GetByID(ctx, id)
	if err != nil {
		// A miss is NOT cached. Negative caching would mean that a user
		// created a moment ago keeps 404ing for the rest of the TTL — which
		// looks exactly like the write having failed. The read that would
		// benefit (an attacker probing random ids) is not one worth
		// optimising.
		return dto.UserDetail{}, err
	}

	platformcache.Set(ctx, s.client, detailKey(id), user, s.ttl)
	return user, nil
}

// List passes straight through. See the type comment for why.
func (s *UserReadStore) List(ctx context.Context, f port.ListUsersFilter) ([]dto.UserListItem, error) {
	return s.next.List(ctx, f)
}

// Search passes straight through.
func (s *UserReadStore) Search(ctx context.Context, term string, limit, offset int) ([]dto.SearchResult, error) {
	return s.next.Search(ctx, term, limit, offset)
}

// CountByStatus is cached on a short TTL with no explicit invalidation.
//
// It is the inverse trade to GetByID: genuinely expensive (an aggregate over
// the whole table), one key, and nobody acts on whether the number is thirty
// seconds old. Invalidating it on every user write would mean a Redis round
// trip on the write path to protect a figure on a dashboard.
func (s *UserReadStore) CountByStatus(ctx context.Context) (map[string]int64, error) {
	if cached, err := platformcache.Get[map[string]int64](ctx, s.client, countsKey); err == nil {
		return cached, nil
	}

	counts, err := s.next.CountByStatus(ctx)
	if err != nil {
		return nil, err
	}

	platformcache.Set(ctx, s.client, countsKey, counts, countsTTL)
	return counts, nil
}

// InvalidateUser evicts one user's cached projection.
//
// It is the same object that does the caching, so there is exactly one place
// that knows the key format. A separate invalidator type would mean two
// places, and the day they disagree is the day the cache starts serving
// records that no longer exist.
func (s *UserReadStore) InvalidateUser(ctx context.Context, id kernel.ID) {
	// The platform client logs and swallows a failure. That is right here:
	// the write has already committed, and failing the request because we
	// could not evict would have clients retrying an operation that
	// succeeded. The TTL is the backstop for exactly this case.
	s.client.Delete(ctx, detailKey(id))
}
