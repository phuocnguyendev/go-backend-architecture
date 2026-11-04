// Package cache wraps Redis with typed helpers.
//
// Design rule for the whole codebase: a cache miss, a timeout or a dead Redis
// must never fail a request. Caching is an optimisation, and treating it as a
// hard dependency turns a latency problem into an outage. Every helper here
// degrades to "no cached value" on error.
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
)

type Client struct {
	rdb     *redis.Client
	log     zerolog.Logger
	enabled bool
}

// Open connects to Redis. When disabled, it returns a client whose operations
// are no-ops, so no call site needs a nil check or a feature flag.
func Open(ctx context.Context, cfg config.Redis, log zerolog.Logger) (*Client, error) {
	if !cfg.Enabled {
		log.Warn().Msg("redis disabled; cache and rate limiting degrade to no-op")
		return &Client{log: log, enabled: false}, nil
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:     cfg.Addr,
		Password: cfg.Password.Reveal(),
		DB:       cfg.DB,
		PoolSize: cfg.PoolSize,
		// Short timeouts: a slow cache must fail fast and fall through to the
		// database, not add its latency on top of the database's.
		DialTimeout:  2 * time.Second,
		ReadTimeout:  500 * time.Millisecond,
		WriteTimeout: 500 * time.Millisecond,
	})

	pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := rdb.Ping(pingCtx).Err(); err != nil {
		return nil, err
	}

	log.Info().Str("addr", cfg.Addr).Msg("redis connected")
	return &Client{rdb: rdb, log: log, enabled: true}, nil
}

func (c *Client) Enabled() bool      { return c.enabled }
func (c *Client) Raw() *redis.Client { return c.rdb }

func (c *Client) Close() error {
	if !c.enabled {
		return nil
	}
	return c.rdb.Close()
}

// Ping is used by the readiness probe.
func (c *Client) Ping(ctx context.Context) error {
	if !c.enabled {
		return nil
	}
	return c.rdb.Ping(ctx).Err()
}

// ErrMiss signals the key was absent. It is returned instead of redis.Nil so
// callers do not import the redis package.
var ErrMiss = errors.New("cache miss")

// Get decodes a JSON value. Any failure — miss, timeout, corrupt payload — is
// reported as a miss so the caller simply recomputes.
func Get[T any](ctx context.Context, c *Client, key string) (T, error) {
	var zero T
	if !c.enabled {
		return zero, ErrMiss
	}
	raw, err := c.rdb.Get(ctx, key).Bytes()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			c.log.Warn().Err(err).Str("key", key).Msg("cache read failed; treating as miss")
		}
		return zero, ErrMiss
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		// A payload we cannot decode is usually a struct that changed shape
		// after a deploy. Drop it rather than serving garbage.
		c.log.Warn().Err(err).Str("key", key).Msg("cache payload invalid; evicting")
		_ = c.rdb.Del(ctx, key).Err()
		return zero, ErrMiss
	}
	return v, nil
}

// Set stores a JSON value. A failure is logged and swallowed: failing the
// request because we could not cache the answer we already computed would be
// absurd.
func Set[T any](ctx context.Context, c *Client, key string, value T, ttl time.Duration) {
	if !c.enabled {
		return
	}
	raw, err := json.Marshal(value)
	if err != nil {
		c.log.Warn().Err(err).Str("key", key).Msg("cache encode failed")
		return
	}
	if err := c.rdb.Set(ctx, key, raw, ttl).Err(); err != nil {
		c.log.Warn().Err(err).Str("key", key).Msg("cache write failed")
	}
}

// Delete evicts keys after a write. Explicit invalidation on the command path
// is what keeps the read path's cached values from going stale; it is far more
// predictable than relying on short TTLs alone.
func (c *Client) Delete(ctx context.Context, keys ...string) {
	if !c.enabled || len(keys) == 0 {
		return
	}
	if err := c.rdb.Del(ctx, keys...).Err(); err != nil {
		c.log.Warn().Err(err).Strs("keys", keys).Msg("cache invalidation failed")
	}
}
