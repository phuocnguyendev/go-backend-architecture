package bootstrap

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
)

// Probe semantics, which are routinely conflated and cause real outages:
//
//	/livez   "is this process wedged?"  — NO dependency checks. If it returned
//	         unhealthy during a database blip, Kubernetes would restart every
//	         pod simultaneously and turn a recoverable incident into an outage.
//	/readyz  "should traffic be routed here?" — checks dependencies. A failing
//	         readiness probe removes one pod from the load balancer, which is
//	         exactly the right response to a pod that cannot reach the database.
//	/healthz "what is the state of everything?" — detailed, admin port only,
//	         for humans during an incident.
type HealthChecker struct {
	c *Container

	mu       sync.Mutex
	cached   readiness
	cachedAt time.Time
	cacheFor time.Duration
	draining atomic.Bool
}

type componentStatus struct {
	Status  string `json:"status"`
	Latency string `json:"latency,omitempty"`
	Error   string `json:"error,omitempty"`
}

type readiness struct {
	Status     string                     `json:"status"`
	Version    string                     `json:"version"`
	Components map[string]componentStatus `json:"components"`
	ok         bool
}

func NewHealthChecker(c *Container) *HealthChecker {
	return &HealthChecker{
		c: c,
		// Probes run every few seconds across every replica. Without caching,
		// the probes themselves become a measurable load on the database —
		// and the health check is the last thing that should contribute to an
		// overload it is meant to detect.
		cacheFor: 2 * time.Second,
	}
}

// BeginDraining is called on SIGTERM. Readiness starts failing immediately
// while the server keeps serving in-flight requests, so the load balancer stops
// sending new traffic before we close the listener. Skipping this step is the
// usual cause of 502s during a deploy.
func (h *HealthChecker) BeginDraining() { h.draining.Store(true) }

func (h *HealthChecker) check(ctx context.Context) readiness {
	h.mu.Lock()
	defer h.mu.Unlock()

	if time.Since(h.cachedAt) < h.cacheFor && h.cachedAt.After(time.Time{}) {
		return h.cached
	}

	res := readiness{
		Status:     "ok",
		Version:    h.c.Config.App.Version,
		Components: map[string]componentStatus{},
		ok:         true,
	}

	// Each dependency gets its own short deadline so one slow check cannot
	// hold the probe past its timeout and get the pod killed.
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	start := time.Now()
	if sqlDB, err := h.c.DB.DB(); err != nil {
		res.Components["postgres"] = componentStatus{Status: "down", Error: err.Error()}
		res.ok = false
	} else if err := sqlDB.PingContext(probeCtx); err != nil {
		res.Components["postgres"] = componentStatus{Status: "down", Error: err.Error()}
		res.ok = false
	} else {
		res.Components["postgres"] = componentStatus{
			Status: "up", Latency: time.Since(start).String(),
		}
	}

	if h.c.Cache.Enabled() {
		start = time.Now()
		if err := h.c.Cache.Ping(probeCtx); err != nil {
			// Redis is degraded, not fatal: caching and rate limiting fall
			// back, but the service can still serve correct responses. Marking
			// the pod unready here would take down capacity for no benefit.
			res.Components["redis"] = componentStatus{Status: "degraded", Error: err.Error()}
		} else {
			res.Components["redis"] = componentStatus{
				Status: "up", Latency: time.Since(start).String(),
			}
		}
	}

	if !res.ok {
		res.Status = "unavailable"
	}

	h.cached, h.cachedAt = res, time.Now()
	return res
}

// NewAdminRouter serves metrics and diagnostics on a separate port that is
// never exposed through the public ingress. Putting /metrics on the public
// router leaks internal topology and request volumes to anyone who asks.
func NewAdminRouter(c *Container, h *HealthChecker) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())

	r.GET("/livez", func(ctx *gin.Context) {
		ctx.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	r.GET("/readyz", func(ctx *gin.Context) {
		if h.draining.Load() {
			ctx.JSON(http.StatusServiceUnavailable, gin.H{"status": "draining"})
			return
		}
		res := h.check(ctx.Request.Context())
		status := http.StatusOK
		if !res.ok {
			status = http.StatusServiceUnavailable
		}
		ctx.JSON(status, gin.H{"status": res.Status})
	})

	r.GET("/healthz", func(ctx *gin.Context) {
		res := h.check(ctx.Request.Context())
		status := http.StatusOK
		if !res.ok {
			status = http.StatusServiceUnavailable
		}
		// Refresh pool gauges at scrape-adjacent time so the detailed view and
		// the metrics agree.
		inUse, idle, maxOpen, waits, _ := database.Stats(c.DB)
		c.Metrics.DBPoolInUse.Set(float64(inUse))
		c.Metrics.DBPoolIdle.Set(float64(idle))
		c.Metrics.DBPoolWaits.Set(float64(waits))

		ctx.JSON(status, gin.H{
			"status":     res.Status,
			"version":    res.Version,
			"components": res.Components,
			"db_pool": gin.H{
				"in_use": inUse, "idle": idle, "max_open": maxOpen, "wait_count": waits,
			},
		})
	})

	r.GET("/metrics", gin.WrapH(promhttp.HandlerFor(
		c.Metrics.Registry, promhttp.HandlerOpts{},
	)))

	return r
}

// StartPoolMetricsCollector keeps the pool gauges current between scrapes.
// It exits when the context is cancelled during shutdown.
func StartPoolMetricsCollector(ctx context.Context, c *Container) {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				inUse, idle, _, waits, _ := database.Stats(c.DB)
				c.Metrics.DBPoolInUse.Set(float64(inUse))
				c.Metrics.DBPoolIdle.Set(float64(idle))
				c.Metrics.DBPoolWaits.Set(float64(waits))
			}
		}
	}()
}
