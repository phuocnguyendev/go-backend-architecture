// Command seed creates the first administrator.
//
// It exists to break a chicken-and-egg problem: creating a user requires the
// `user:create` permission, and on a fresh database nobody holds it. The
// alternatives are worse — a password hash committed in a migration, or a
// permanent unauthenticated "first run" endpoint guarded by a flag somebody
// will forget to flip. A one-shot command run by an operator who already has
// deployment access grants no authority that person did not already have.
//
// It is idempotent. Running it twice reports the existing account and exits
// zero, because a pipeline step that fails on a re-run is a step people
// disable.
package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/logger"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		email    = flag.String("email", envOr("SEED_ADMIN_EMAIL", ""), "administrator email address")
		fullName = flag.String("name", envOr("SEED_ADMIN_NAME", "Platform Administrator"), "administrator full name")
		role     = flag.String("role", "admin", "role to grant, by name")
	)
	flag.Parse()

	if strings.TrimSpace(*email) == "" {
		return fmt.Errorf("an email address is required (-email or SEED_ADMIN_EMAIL)")
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// The password is never a command-line flag. Arguments are visible in
	// `ps`, in shell history and in a container's inspect output; an
	// environment variable is visible in fewer of those and is what every
	// secret manager already injects.
	password, generated, err := resolvePassword(cfg)
	if err != nil {
		return err
	}

	log := logger.New(cfg.App.Name, cfg.App.Version, string(cfg.App.Environment), false, true)

	// Only the database is opened. This command publishes nothing, serves
	// nothing and caches nothing, so dialling Redis and the broker would only
	// add ways for it to fail.
	db, err := database.Open(context.Background(), cfg.Database, log)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer func() { _ = database.Close(db) }()

	module := identity.New(identity.Deps{
		DB:   db,
		Tx:   database.NewTxManager(db),
		Auth: cfg.Auth,
	})

	result, err := module.SeedAdmin(context.Background(), identity.AdminSeed{
		Email:    *email,
		FullName: *fullName,
		Password: password,
		RoleName: *role,
	})
	if err != nil {
		return err
	}

	if !result.Created {
		// Not an error. Report it plainly and exit zero.
		fmt.Printf("administrator %s already exists (%s); nothing to do\n", *email, result.UserID)
		return nil
	}

	fmt.Printf("created administrator %s (%s) with role %q\n", *email, result.UserID, *role)
	if generated {
		// Printed exactly once, to stdout, and never stored. Anyone who can
		// read this output could have read the database anyway.
		fmt.Printf("\ngenerated password: %s\n", password)
		fmt.Println("store it now — it is not recoverable and will not be shown again")
	}
	return nil
}

// resolvePassword takes the supplied password, or generates one.
//
// In production a password MUST be supplied. Generating one there would mean
// printing a live administrator credential to a stream that is almost
// certainly being collected by a log shipper — which puts it in a system with
// weaker access control than the database it protects, forever.
func resolvePassword(cfg *config.Config) (password string, generated bool, err error) {
	if supplied := os.Getenv("SEED_ADMIN_PASSWORD"); supplied != "" {
		return supplied, false, nil
	}
	if cfg.App.Environment.IsProduction() {
		return "", false, fmt.Errorf(
			"SEED_ADMIN_PASSWORD is required in production; generating one would print a live credential to the logs")
	}

	pw, err := generatePassword(cfg.Auth.MinPasswordLength)
	if err != nil {
		return "", false, err
	}
	return pw, true, nil
}

// Character classes, chosen so the result always satisfies the default
// password policy. Visually ambiguous characters (O/0, l/1/I) are left out,
// because this password gets read off a terminal and typed into a form at
// least once.
const (
	lowers  = "abcdefghijkmnopqrstuvwxyz"
	uppers  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	digits  = "23456789"
	symbols = "!@#$%^&*-_=+"
)

// generatePassword builds a password from the OS CSPRNG.
//
// It guarantees one character from each required class rather than hoping a
// random draw happens to contain them — a 20-character random string missing
// a digit is rare, and a seed command that fails one time in fifty with
// "password does not meet the policy" is the kind of flake nobody ever gets
// round to fixing.
func generatePassword(minLength int) (string, error) {
	length := minLength + 12
	if length < 20 {
		length = 20
	}

	alphabet := lowers + uppers + digits + symbols
	out := make([]byte, 0, length)

	// One guaranteed character per class.
	for _, class := range []string{lowers, uppers, digits, symbols} {
		c, err := pick(class)
		if err != nil {
			return "", err
		}
		out = append(out, c)
	}
	for len(out) < length {
		c, err := pick(alphabet)
		if err != nil {
			return "", err
		}
		out = append(out, c)
	}

	// Shuffle, so the guaranteed characters are not always in the first four
	// positions — which would hand an attacker four characters of structure
	// for free.
	for i := len(out) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := n.Int64()
		out[i], out[j] = out[j], out[i]
	}

	return string(out), nil
}

func pick(set string) (byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
	if err != nil {
		// A failing CSPRNG is not something to paper over with a fallback.
		return 0, fmt.Errorf("read random: %w", err)
	}
	return set[n.Int64()], nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
