package httpx

import "context"

type requestIDKey struct{}

// HeaderRequestID is both accepted from the client (so a caller can correlate
// across services) and always echoed back.
const HeaderRequestID = "X-Request-ID"

// WithRequestID stores the correlation id on the context.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestIDFromContext returns the correlation id, or "" if the request did not
// pass through the requestid middleware (background jobs, tests).
func RequestIDFromContext(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDKey{}).(string); ok {
		return id
	}
	return ""
}
