package database

import (
	"context"
	"database/sql"
	"fmt"

	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
)

type txKey struct{}

// txManager is the GORM implementation of transaction.Manager.
type txManager struct {
	db *gorm.DB
}

// NewTxManager returns the unit-of-work implementation. It is bound to the
// transaction.Manager interface at the composition root, so the application
// layer never sees this type.
func NewTxManager(db *gorm.DB) transaction.Manager {
	return &txManager{db: db}
}

// Do runs fn inside a transaction, putting the transactional *gorm.DB on the
// context so repositories can find it.
//
// Nested calls join the outer transaction. This matters because a command
// handler may call a domain service that itself wants a transaction; opening a
// second one would deadlock against the first on any row the outer transaction
// already touched.
func (m *txManager) Do(ctx context.Context, fn func(ctx context.Context) error) error {
	if _, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return fn(ctx)
	}

	return m.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(context.WithValue(ctx, txKey{}, tx))
	}, &sql.TxOptions{
		// READ COMMITTED is Postgres's default and the right choice here.
		// Concurrency anomalies that matter (lost updates) are handled by
		// optimistic locking on the aggregate's version column, which is
		// cheaper and clearer than SERIALIZABLE retry loops.
		Isolation: sql.LevelReadCommitted,
	})
}

// FromContext returns the handle a repository should use: the ambient
// transaction when one is open, otherwise the pool.
//
// This is what lets a repository method be transaction-agnostic. The same
// repo.Save works inside a command handler's transaction and standalone in a
// test, with no flag and no second code path.
func FromContext(ctx context.Context, fallback *gorm.DB) *gorm.DB {
	if tx, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return tx.WithContext(ctx)
	}
	return fallback.WithContext(ctx)
}

// InTransaction reports whether a transaction is active. Used by assertions in
// repository code that must never run outside one (for example appending to
// the outbox).
func InTransaction(ctx context.Context) bool {
	_, ok := ctx.Value(txKey{}).(*gorm.DB)
	return ok
}

// RequireTransaction returns an error if called outside a transaction. Call it
// at the top of any write that must be atomic with its caller.
func RequireTransaction(ctx context.Context, op string) error {
	if !InTransaction(ctx) {
		return fmt.Errorf("%s must run inside a transaction", op)
	}
	return nil
}
