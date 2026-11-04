package httpx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// The doc types restate the runtime envelopes with concrete fields, because a
// schema generator cannot describe `Data any`. These tests are what keeps the
// restatement honest: a field added to Meta or to the error body without being
// added to its documented twin fails here rather than silently producing an
// OpenAPI document that lies.

func jsonKeys(t *testing.T, v any) []string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)

	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &m))

	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestPageMeta_MatchesTheRuntimeMeta(t *testing.T) {
	total := int64(7)
	runtime := Meta{Limit: 20, NextCursor: "abc", HasMore: true, Total: &total}
	documented := PageMeta{Limit: 20, NextCursor: "abc", HasMore: true, Total: &total}

	assert.ElementsMatch(t, jsonKeys(t, runtime), jsonKeys(t, documented))

	// Field count as well as names: a field that is documented but not
	// emitted would pass the key comparison only because omitempty hid it.
	assert.Equal(t,
		reflect.TypeOf(runtime).NumField(),
		reflect.TypeOf(documented).NumField(),
	)
}

func TestErrorResponse_MatchesWhatTheErrorWriterEmits(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/", func(c *gin.Context) {
		Error(c, apperr.Conflict(apperr.CodeUserEmailTaken, "That email address is already registered").
			WithDetails(apperr.FieldError{Field: "email", Rule: "unique"}))
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusConflict, w.Code)

	// The documented type must be able to absorb a real response without
	// losing anything.
	var documented ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &documented))
	assert.Equal(t, apperr.CodeUserEmailTaken, documented.Error.Code)
	assert.Equal(t, "That email address is already registered", documented.Error.Message)
	require.Len(t, documented.Error.Details, 1)
	assert.Equal(t, "email", documented.Error.Details[0].Field)

	// And the keys must line up in both directions, so a field added to the
	// runtime body is noticed here.
	var actual map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &actual))
	require.Contains(t, actual, "error")

	var body map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(actual["error"], &body))

	documentedKeys := jsonKeys(t, ErrorDetail{
		Code:      "X",
		Message:   "y",
		Details:   []apperr.FieldError{{Field: "f"}},
		RequestID: "r",
		Timestamp: time.Now(),
	})
	for k := range body {
		assert.Contains(t, documentedKeys, k, "the runtime error body emits %q, which is undocumented", k)
	}
}

func TestPaged_EmptyPageSerialisesAsAnArray(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/", func(c *gin.Context) {
		Paged(c, kernel.Page[string]{Limit: 20})
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

	// `"data": []`, never `"data": null`. A client should not have to
	// nil-check a collection it asked for.
	assert.JSONEq(t,
		`{"data":[],"meta":{"limit":20,"has_more":false}}`,
		w.Body.String(),
	)
}
