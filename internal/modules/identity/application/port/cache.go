package port

import (
	"context"

	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// UserCache evicts a cached read model.
//
// It is a separate, one-method port rather than something bolted onto
// UserReadStore, because the two have opposite directions: the read store is
// consumed by queries, this is consumed by commands. A command handler that
// held a read store would be able to read through it, and the first time
// somebody did that to "check something before writing" the CQRS split would
// be over.
//
// # Why commands invalidate at all
//
// The alternative is a short TTL and nothing else. That fails the most common
// interaction in any admin UI: save a user, land back on their detail page,
// and see the old values for the next thirty seconds. Users report that as
// data loss, and they are not wrong to.
//
// # Why there is no error
//
// A failed eviction must not fail the write — the write already committed, and
// reporting it as an error would have clients retrying an operation that
// succeeded. The implementation logs instead. The consequence is that a Redis
// blip can serve a stale record for up to the TTL, which is the reason the TTL
// is minutes rather than hours: the eviction is the fast path, the TTL is the
// backstop, and a cache needs both.
type UserCache interface {
	// InvalidateUser evicts everything cached about one user. It is called
	// AFTER the transaction commits — evicting before would leave a window in
	// which a concurrent read repopulates the entry from the pre-commit
	// snapshot and the stale value then survives for the full TTL.
	InvalidateUser(ctx context.Context, id kernel.ID)
}

// NoopUserCache is what the module wires when Redis is disabled.
//
// A no-op implementation rather than a nil check at each call site: handlers
// should not contain `if cache != nil`, because that branch is the one nobody
// tests and it is where the nil-pointer panic eventually comes from.
type NoopUserCache struct{}

var _ UserCache = NoopUserCache{}

func (NoopUserCache) InvalidateUser(context.Context, kernel.ID) {}
