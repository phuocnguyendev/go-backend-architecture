// Package telemetry sets up OpenTelemetry tracing and Prometheus metrics.
//
// Tracing answers "where did this request spend its time, across which
// components"; metrics answer "how is the system behaving in aggregate"; logs
// answer "what exactly happened in this one case". All three are correlated by
// trace_id, which is why the logger pulls it from the span context.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	sdkresource "go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
)

// Provider owns the tracing pipeline so the caller can shut it down cleanly.
type Provider struct {
	tracer   trace.Tracer
	shutdown func(context.Context) error
}

func (p *Provider) Tracer() trace.Tracer { return p.tracer }

// Shutdown flushes buffered spans. It must run before the process exits,
// otherwise the spans for the request that caused the crash are the ones you
// lose — exactly the ones you need.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p.shutdown == nil {
		return nil
	}
	return p.shutdown(ctx)
}

// Init configures the global tracer provider and W3C propagation.
//
// When telemetry is disabled it returns a no-op tracer rather than nil, so call
// sites never need a nil check and local development does not require a
// collector.
func Init(ctx context.Context, cfg config.Config) (*Provider, error) {
	if !cfg.Telemetry.Enabled {
		return &Provider{tracer: noop.NewTracerProvider().Tracer(cfg.App.Name)}, nil
	}

	res, err := sdkresource.Merge(
		sdkresource.Default(),
		sdkresource.NewWithAttributes(
			semconv.SchemaURL,
			semconv.ServiceName(cfg.App.Name),
			semconv.ServiceVersion(cfg.App.Version),
			attribute.String("deployment.environment", string(cfg.App.Environment)),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("build otel resource: %w", err)
	}

	exporter, err := otlptracegrpc.New(ctx,
		otlptracegrpc.WithEndpoint(cfg.Telemetry.OTLPEndpoint),
		otlptracegrpc.WithInsecure(), // TLS is terminated by the collector sidecar
	)
	if err != nil {
		return nil, fmt.Errorf("create otlp exporter: %w", err)
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter,
			sdktrace.WithBatchTimeout(5*time.Second),
			sdktrace.WithMaxExportBatchSize(512),
		),
		sdktrace.WithResource(res),
		// ParentBased keeps a trace intact across services: if an upstream
		// caller sampled the trace, we sample it too, so you never get a trace
		// with holes in the middle.
		sdktrace.WithSampler(sdktrace.ParentBased(
			sdktrace.TraceIDRatioBased(cfg.Telemetry.SampleRatio),
		)),
	)

	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, // W3C traceparent
		propagation.Baggage{},
	))

	return &Provider{
		tracer: tp.Tracer(cfg.App.Name),
		shutdown: func(ctx context.Context) error {
			return errors.Join(tp.ForceFlush(ctx), tp.Shutdown(ctx))
		},
	}, nil
}
