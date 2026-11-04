// Package logger provides structured logging with trace correlation.
//
// Every log line emitted while handling a request carries request_id and, when
// tracing is on, trace_id and span_id. That is what makes logs and traces
// joinable: find a slow span in the tracing UI, paste its trace_id into the log
// search, and you have the exact lines for that request.
package logger

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace"
)

type ctxKey struct{}

// New builds the root logger.
//
// Production emits JSON to stdout (the container runtime collects it; writing
// log files inside a container is an anti-pattern). Local development gets a
// human-readable console writer.
func New(serviceName, version, environment string, debug bool, pretty bool) zerolog.Logger {
	zerolog.TimeFieldFormat = time.RFC3339Nano
	// Log the field name "message" rather than zerolog's default "message"/"msg"
	// ambiguity across versions; fix it explicitly so log parsers are stable.
	zerolog.MessageFieldName = "message"
	zerolog.ErrorFieldName = "error"
	zerolog.LevelFieldName = "level"
	zerolog.TimestampFieldName = "timestamp"

	level := zerolog.InfoLevel
	if debug {
		level = zerolog.DebugLevel
	}

	var out io.Writer = os.Stdout
	if pretty {
		out = zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: "15:04:05.000"}
	}

	return zerolog.New(out).
		Level(level).
		With().
		Timestamp().
		Str("service", serviceName).
		Str("version", version).
		Str("env", environment).
		Logger()
}

// WithContext stores a logger in the context so downstream layers can log with
// the request's fields already attached, without threading a logger parameter
// through every function signature.
func WithContext(ctx context.Context, l zerolog.Logger) context.Context {
	return context.WithValue(ctx, ctxKey{}, l)
}

// FromContext returns the request-scoped logger, falling back to a disabled
// logger so that library code calling FromContext in a background goroutine
// never panics and never spams output.
func FromContext(ctx context.Context) zerolog.Logger {
	if l, ok := ctx.Value(ctxKey{}).(zerolog.Logger); ok {
		return l
	}
	return zerolog.Nop()
}

// WithTrace enriches a logger with the active span's identifiers. Call it once
// per request, after the tracing middleware has started the span.
func WithTrace(ctx context.Context, l zerolog.Logger) zerolog.Logger {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return l
	}
	return l.With().
		Str("trace_id", sc.TraceID().String()).
		Str("span_id", sc.SpanID().String()).
		Logger()
}
