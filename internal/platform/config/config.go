// Package config loads and validates every setting the process needs.
//
// Two principles drive the design:
//
//  1. Fail fast. Configuration is validated once at startup and the process
//     refuses to boot if anything required is missing or nonsensical. A service
//     that starts with an empty JWT secret and only fails on the first login is
//     far worse than one that never starts.
//  2. Secrets are typed. Anything sensitive is a Secret, so dumping the config
//     struct cannot leak it.
package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"
)

type Environment string

const (
	EnvLocal       Environment = "local"
	EnvDevelopment Environment = "development"
	EnvStaging     Environment = "staging"
	EnvProduction  Environment = "production"
)

func (e Environment) IsProduction() bool { return e == EnvProduction }
func (e Environment) IsLocal() bool      { return e == EnvLocal }

// Config is the whole configuration surface of the process. Both cmd/api and
// cmd/worker load the same struct; a worker simply ignores the HTTP section.
type Config struct {
	App       App       `envPrefix:"APP_"`
	HTTP      HTTP      `envPrefix:"HTTP_"`
	Database  Database  `envPrefix:"DB_"`
	Redis     Redis     `envPrefix:"REDIS_"`
	RabbitMQ  RabbitMQ  `envPrefix:"RABBITMQ_"`
	Auth      Auth      `envPrefix:"AUTH_"`
	Telemetry Telemetry `envPrefix:"OTEL_"`
	RateLimit RateLimit `envPrefix:"RATELIMIT_"`
}

type App struct {
	Name        string      `env:"NAME" envDefault:"backend"`
	Environment Environment `env:"ENV" envDefault:"local"`
	Version     string      `env:"VERSION" envDefault:"dev"`
	// Debug enables verbose logging and pretty console output. Forced off in
	// production regardless of the env var.
	Debug bool `env:"DEBUG" envDefault:"false"`
}

type HTTP struct {
	Host string `env:"HOST" envDefault:"0.0.0.0"`
	Port int    `env:"PORT" envDefault:"8080"`
	// AdminPort serves metrics and detailed health. It is bound separately so
	// it can be kept off the public load balancer.
	AdminPort int `env:"ADMIN_PORT" envDefault:"9090"`
	// ReadTimeout bounds how long a slow client can hold a connection while
	// sending its request; it is the main defence against Slowloris.
	ReadTimeout  time.Duration `env:"READ_TIMEOUT" envDefault:"10s"`
	WriteTimeout time.Duration `env:"WRITE_TIMEOUT" envDefault:"30s"`
	IdleTimeout  time.Duration `env:"IDLE_TIMEOUT" envDefault:"120s"`
	// ShutdownTimeout must stay below the orchestrator's grace period,
	// otherwise the pod is SIGKILLed mid-drain.
	ShutdownTimeout time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"25s"`
	// MaxBodyBytes caps request bodies. Without it, a single client can push
	// the process into an OOM kill.
	MaxBodyBytes   int64    `env:"MAX_BODY_BYTES" envDefault:"1048576"`
	TrustedProxies []string `env:"TRUSTED_PROXIES" envSeparator:","`
	CORSOrigins    []string `env:"CORS_ORIGINS" envSeparator:","`
}

type Database struct {
	Host     string `env:"HOST" envDefault:"localhost"`
	Port     int    `env:"PORT" envDefault:"5432"`
	User     string `env:"USER" envDefault:"postgres"`
	Password Secret `env:"PASSWORD"`
	Name     string `env:"NAME" envDefault:"backend"`
	SSLMode  string `env:"SSLMODE" envDefault:"disable"`

	// MaxOpenConns is per process instance. Postgres does not get faster with
	// more connections — past roughly (2 * cores + effective_spindles) it gets
	// slower. Size this as (postgres max_connections * 0.8) / instance_count
	// and leave headroom for migrations and psql sessions.
	MaxOpenConns int `env:"MAX_OPEN_CONNS" envDefault:"25"`
	// MaxIdleConns should equal MaxOpenConns. A lower value makes the pool
	// churn connections under bursty load, and TCP+TLS+auth handshakes are
	// expensive.
	MaxIdleConns int `env:"MAX_IDLE_CONNS" envDefault:"25"`
	// ConnMaxLifetime forces periodic reconnection so DNS changes, failovers
	// and connection poolers are picked up without a restart.
	ConnMaxLifetime time.Duration `env:"CONN_MAX_LIFETIME" envDefault:"30m"`
	ConnMaxIdleTime time.Duration `env:"CONN_MAX_IDLE_TIME" envDefault:"5m"`
	// StatementTimeout is applied per session. A query with no timeout can pin
	// a connection forever and exhaust the pool.
	StatementTimeout time.Duration `env:"STATEMENT_TIMEOUT" envDefault:"15s"`
	// LogSlowQueries marks any query above this threshold in the logs.
	SlowQueryThreshold time.Duration `env:"SLOW_QUERY_THRESHOLD" envDefault:"200ms"`
}

// DSN builds the libpq connection string. Note Password.Reveal() — the only
// place in the codebase the plaintext is touched.
func (d Database) DSN() string {
	return fmt.Sprintf(
		"host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		d.Host, d.Port, d.User, d.Password.Reveal(), d.Name, d.SSLMode,
	)
}

type Redis struct {
	Addr     string `env:"ADDR" envDefault:"localhost:6379"`
	Password Secret `env:"PASSWORD"`
	DB       int    `env:"DB" envDefault:"0"`
	PoolSize int    `env:"POOL_SIZE" envDefault:"20"`
	// Enabled lets the service run without Redis in development. Caching and
	// rate limiting degrade gracefully; they do not crash the process.
	Enabled bool `env:"ENABLED" envDefault:"true"`
}

type RabbitMQ struct {
	URL      Secret `env:"URL" envDefault:"amqp://guest:guest@localhost:5672/"`
	Exchange string `env:"EXCHANGE" envDefault:"domain.events"`
	// Enabled is false until there is an actual async consumer. The outbox
	// table is still written to, so no events are lost in the meantime.
	Enabled bool `env:"ENABLED" envDefault:"false"`
	// OutboxPollInterval controls publisher latency vs database load.
	OutboxPollInterval time.Duration `env:"OUTBOX_POLL_INTERVAL" envDefault:"1s"`
	OutboxBatchSize    int           `env:"OUTBOX_BATCH_SIZE" envDefault:"100"`
}

type Auth struct {
	// JWTSecret must be at least 32 bytes. Validated below.
	JWTSecret Secret `env:"JWT_SECRET"`
	Issuer    string `env:"JWT_ISSUER" envDefault:"backend"`
	Audience  string `env:"JWT_AUDIENCE" envDefault:"backend-api"`
	// AccessTokenTTL is deliberately short. Access tokens cannot be revoked,
	// so their lifetime is the window of damage from a stolen token.
	AccessTokenTTL time.Duration `env:"ACCESS_TOKEN_TTL" envDefault:"15m"`
	// RefreshTokenTTL is the absolute session lifetime. Rotation does not
	// extend it beyond this.
	RefreshTokenTTL time.Duration `env:"REFRESH_TOKEN_TTL" envDefault:"720h"`

	// Argon2id parameters. OWASP-aligned defaults; raise Memory first when
	// hardening, since memory cost is what defeats GPU attacks.
	Argon2Memory      uint32 `env:"ARGON2_MEMORY_KIB" envDefault:"65536"`
	Argon2Iterations  uint32 `env:"ARGON2_ITERATIONS" envDefault:"3"`
	Argon2Parallelism uint8  `env:"ARGON2_PARALLELISM" envDefault:"2"`
	Argon2SaltLength  uint32 `env:"ARGON2_SALT_LENGTH" envDefault:"16"`
	Argon2KeyLength   uint32 `env:"ARGON2_KEY_LENGTH" envDefault:"32"`

	MinPasswordLength int `env:"MIN_PASSWORD_LENGTH" envDefault:"12"`
	// MaxPasswordLength bounds Argon2 input. Hashing a 10MB "password" is a
	// cheap way for an attacker to burn all your CPU.
	MaxPasswordLength int `env:"MAX_PASSWORD_LENGTH" envDefault:"128"`
}

type Telemetry struct {
	Enabled      bool    `env:"ENABLED" envDefault:"false"`
	OTLPEndpoint string  `env:"EXPORTER_OTLP_ENDPOINT" envDefault:"localhost:4317"`
	SampleRatio  float64 `env:"TRACES_SAMPLER_ARG" envDefault:"1.0"`
}

type RateLimit struct {
	Enabled bool `env:"ENABLED" envDefault:"true"`
	// Global applies per client IP across the API.
	GlobalRequests int           `env:"GLOBAL_REQUESTS" envDefault:"300"`
	GlobalWindow   time.Duration `env:"GLOBAL_WINDOW" envDefault:"1m"`
	// Login is much tighter: credential stuffing is the attack we care about.
	LoginRequests int           `env:"LOGIN_REQUESTS" envDefault:"5"`
	LoginWindow   time.Duration `env:"LOGIN_WINDOW" envDefault:"1m"`
}

// Load reads .env (local convenience only; absent in production) then the
// environment, then validates. The returned error is fatal by design.
func Load() (*Config, error) {
	// A missing .env is not an error: in production, config comes from the
	// orchestrator's environment and no file exists.
	_ = godotenv.Load()

	cfg := &Config{}
	if err := env.Parse(cfg); err != nil {
		return nil, fmt.Errorf("parse environment: %w", err)
	}
	cfg.normalise()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) normalise() {
	if c.App.Environment.IsProduction() {
		// Never allow verbose debug output in production, whatever the env
		// says. Debug logging has leaked credentials in more than one postmortem.
		c.App.Debug = false
	}
	if c.Database.MaxIdleConns > c.Database.MaxOpenConns {
		c.Database.MaxIdleConns = c.Database.MaxOpenConns
	}
	for i, o := range c.HTTP.CORSOrigins {
		c.HTTP.CORSOrigins[i] = strings.TrimSpace(o)
	}
}

// Validate enforces the invariants that must hold before the process accepts
// traffic. Each check exists because getting it wrong is a production incident,
// not a style preference.
func (c *Config) Validate() error {
	var errs []error

	switch c.App.Environment {
	case EnvLocal, EnvDevelopment, EnvStaging, EnvProduction:
	default:
		errs = append(errs, fmt.Errorf("APP_ENV %q is not one of local|development|staging|production", c.App.Environment))
	}

	if c.Auth.JWTSecret.IsZero() {
		errs = append(errs, errors.New("AUTH_JWT_SECRET is required"))
	} else if len(c.Auth.JWTSecret.Reveal()) < 32 {
		errs = append(errs, errors.New("AUTH_JWT_SECRET must be at least 32 bytes"))
	}

	if c.Database.Password.IsZero() && !c.App.Environment.IsLocal() {
		errs = append(errs, errors.New("DB_PASSWORD is required outside local"))
	}
	if c.Database.MaxOpenConns < 1 {
		errs = append(errs, errors.New("DB_MAX_OPEN_CONNS must be >= 1"))
	}
	if c.Auth.MinPasswordLength < 8 {
		errs = append(errs, errors.New("AUTH_MIN_PASSWORD_LENGTH must be >= 8"))
	}
	if c.Auth.AccessTokenTTL > time.Hour {
		errs = append(errs, errors.New("AUTH_ACCESS_TOKEN_TTL above 1h defeats the point of short-lived access tokens"))
	}

	if c.App.Environment.IsProduction() {
		if c.Database.SSLMode == "disable" {
			errs = append(errs, errors.New("DB_SSLMODE must not be 'disable' in production"))
		}
		for _, o := range c.HTTP.CORSOrigins {
			if o == "*" {
				errs = append(errs, errors.New("HTTP_CORS_ORIGINS must not contain '*' in production"))
			}
		}
		if c.HTTP.ShutdownTimeout <= 0 {
			errs = append(errs, errors.New("HTTP_SHUTDOWN_TIMEOUT must be positive in production"))
		}
	}

	return errors.Join(errs...)
}
