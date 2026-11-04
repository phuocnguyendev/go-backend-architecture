package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// AdminSeed describes the first administrator.
//
// Every deployment has a chicken-and-egg problem: creating a user requires
// `user:create`, and nobody holds it yet. Something has to break the cycle.
// The three usual answers, and why this is the one chosen:
//
//   - A row in a migration. Tempting, and wrong: the password hash would be
//     in version control, every environment would share it, and rotating it
//     would mean a migration.
//   - A hidden "first run" HTTP endpoint. A permanent unauthenticated path to
//     administrator creation, protected only by a flag someone will forget to
//     flip.
//   - A one-shot command run by an operator who already has deployment
//     access. That person can already read the database; giving them a
//     supported way to create the first account grants no new authority.
type AdminSeed struct {
	Email    string
	FullName string
	Password string
	// RoleName is the role to grant, resolved by name against the roles
	// seeded in migration 000002. By name rather than by id so the command
	// line reads `--role admin` instead of a UUID nobody can verify.
	RoleName string
}

// SeedResult says what happened, so the caller can report it honestly.
type SeedResult struct {
	UserID kernel.ID
	// Created is false when the account already existed. The command is
	// idempotent on purpose: it runs from a deployment pipeline, and a
	// pipeline step that fails on a second run is a step people disable.
	Created bool
}

// seeder holds what SeedAdmin needs. It is built in New() alongside everything
// else, so the seed path uses the same repositories, the same hasher and the
// same aggregate as a real signup — which is the point. A seeding path with
// its own INSERT is how you end up with one account whose password hash does
// not match the format the login code expects.
type seeder struct {
	tx     transaction.Manager
	users  domain.UserRepository
	roles  domain.RoleRepository
	outbox port.Outbox
	hasher port.PasswordHasher
	clock  port.Clock
	policy domain.PasswordPolicy
}

// SeedAdmin creates the first administrator, or reports that it already
// exists.
func (m *Module) SeedAdmin(ctx context.Context, seed AdminSeed) (SeedResult, error) {
	s := m.seeder

	email, err := domain.NewEmail(seed.Email)
	if err != nil {
		return SeedResult{}, fmt.Errorf("admin email: %w", err)
	}
	fullName, err := domain.NewFullName(seed.FullName)
	if err != nil {
		return SeedResult{}, fmt.Errorf("admin name: %w", err)
	}

	// The seeded account's password is held to the SAME policy as everyone
	// else's. An administrator account exempted from the rules is the account
	// an attacker goes for first.
	raw, err := domain.NewRawPassword(seed.Password, s.policy)
	if err != nil {
		return SeedResult{}, fmt.Errorf("admin password: %w", err)
	}

	if existing, err := s.users.FindByEmail(ctx, email); err == nil {
		return SeedResult{UserID: existing.ID(), Created: false}, nil
	} else if !errors.Is(err, domain.ErrUserNotFound) {
		return SeedResult{}, fmt.Errorf("look up existing admin: %w", err)
	}

	// Hashed outside the transaction, for the same reason as every other
	// write path: Argon2id holds a pooled connection for tens of milliseconds
	// while doing no database work.
	hash, err := s.hasher.Hash(raw)
	if err != nil {
		return SeedResult{}, fmt.Errorf("hash admin password: %w", err)
	}

	now := s.clock.Now()
	var user *domain.User

	err = s.tx.Do(ctx, func(ctx context.Context) error {
		role, err := s.roles.FindByName(ctx, seed.RoleName)
		if err != nil {
			return fmt.Errorf("role %q: %w", seed.RoleName, err)
		}

		user, err = domain.NewUser(kernel.NewID(), email, fullName, hash, now)
		if err != nil {
			return err
		}
		if err := user.AssignRoles([]kernel.ID{role.ID()}, now); err != nil {
			return err
		}

		// Activated directly, which is the one thing this path does that no
		// HTTP request can. A pending account cannot sign in, and there is
		// nobody to verify its email — so the account would be useless. It is
		// also why this must be a deliberate operator action rather than an
		// endpoint.
		if err := user.Activate(now); err != nil {
			return err
		}

		if err := s.users.Save(ctx, user); err != nil {
			return err
		}
		// The events go through the outbox like any other write, so a
		// consumer that provisions resources per user sees the first
		// administrator too.
		return s.outbox.Append(ctx, user.PullEvents())
	})
	if err != nil {
		return SeedResult{}, err
	}

	return SeedResult{UserID: user.ID(), Created: true}, nil
}
