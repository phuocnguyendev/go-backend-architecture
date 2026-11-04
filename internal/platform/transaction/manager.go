// Package transaction declares the unit-of-work boundary.
//
// It contains an interface and nothing else — no gorm, no sql, no driver. That
// is the whole point: the application layer owns the transaction boundary and
// must be able to express it without importing a database package, otherwise
// the dependency rule is broken on the very first use case.
//
// The GORM implementation lives in platform/database and is injected at the
// composition root.
package transaction

import "context"

// Manager runs a function inside a database transaction.
//
// Semantics the implementation must guarantee:
//
//   - The ctx passed to fn carries the transaction. Repositories pull it from
//     there, so no handler ever passes a *gorm.DB around.
//   - A non-nil error from fn rolls back; nil commits.
//   - A panic inside fn rolls back and re-panics.
//   - A nested Do joins the existing transaction rather than opening a second
//     one, so a handler can compose smaller operations safely.
type Manager interface {
	Do(ctx context.Context, fn func(ctx context.Context) error) error
}

// ManagerFunc adapts a plain function to Manager. Useful in unit tests:
//
//	var noTx transaction.Manager = transaction.ManagerFunc(
//	    func(ctx context.Context, fn func(context.Context) error) error {
//	        return fn(ctx)
//	    })
type ManagerFunc func(ctx context.Context, fn func(ctx context.Context) error) error

func (f ManagerFunc) Do(ctx context.Context, fn func(ctx context.Context) error) error {
	return f(ctx, fn)
}
