package http

import (
	"errors"
	"io"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/validatorx"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// bindJSON decodes and validates a request body.
//
// It returns an *apperr.Error that already names the offending JSON fields,
// because validatorx registered a tag-name function that reports "full_name"
// rather than "FullName". A client that sent JSON must get its errors back in
// terms of JSON.
func bindJSON(c *gin.Context, dst any) error {
	if err := c.ShouldBindJSON(dst); err != nil {
		return translateBinding(err)
	}
	return nil
}

// bindQuery decodes and validates a query string.
func bindQuery(c *gin.Context, dst any) error {
	if err := c.ShouldBindQuery(dst); err != nil {
		return translateBinding(err)
	}
	return nil
}

// translateBinding separates "this is not valid JSON" from "this JSON is not
// acceptable".
//
// The distinction matters to a client: a malformed body is a bug in its
// serialisation, while a field error is something a user can fix. Both are
// 422 here rather than 400, because the request was syntactically a valid
// HTTP request — the entity it carried is what we could not process.
func translateBinding(err error) error {
	// An empty body surfaces as io.EOF from the JSON decoder. It is worth its
	// own message: "unexpected end of JSON input" sends people hunting for a
	// serialisation bug when they simply forgot to send anything.
	if errors.Is(err, io.EOF) {
		return apperr.Validation(apperr.CodeMalformedBody, "A request body is required")
	}
	// A type mismatch or a syntax error is not a ValidationErrors, and
	// validatorx.Translate already maps those to CodeMalformedBody.
	return validatorx.Translate(err)
}

// parseIDs converts a list of UUID strings into domain identifiers.
//
// The uuid binding tag has already rejected anything malformed, so a failure
// here means the tag and this parser disagree — which is worth reporting
// precisely rather than as a generic 500.
func parseIDs(raw []string, field string) ([]kernel.ID, error) {
	if len(raw) == 0 {
		// An explicitly empty array and an absent one both become an empty
		// slice; the caller distinguishes them by the pointer, not by this.
		return []kernel.ID{}, nil
	}

	out := make([]kernel.ID, 0, len(raw))
	for i, s := range raw {
		id, err := kernel.ParseID(strings.TrimSpace(s))
		if err != nil {
			return nil, apperr.Validation(apperr.CodeValidation,
				"One or more identifiers are not valid UUIDs").
				WithDetails(apperr.FieldError{
					Field: field + "[" + itoa(i) + "]",
					Rule:  "uuid",
				})
		}
		out = append(out, id)
	}
	return out, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
