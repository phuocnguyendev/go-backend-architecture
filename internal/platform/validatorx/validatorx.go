// Package validatorx configures request-DTO validation.
//
// This is stage 1 of three-stage validation:
//
//	stage 1 (here)        shape: required, max length, email format, enum member
//	stage 2 (application) cross-entity rules needing I/O: "email not taken"
//	stage 3 (domain)      invariants, enforced in constructors so an invalid
//	                      aggregate is unconstructible
//
// Stage 1 is a filter, not a guarantee. Never rely on it for a business rule:
// a command issued by a message consumer or a test never passes through it.
package validatorx

import (
	"errors"
	"reflect"
	"strings"
	"unicode"

	"github.com/gin-gonic/gin/binding"
	"github.com/go-playground/validator/v10"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
)

// Register wires custom rules and JSON field naming into the validator that
// Gin uses for ShouldBindJSON. Called once at startup.
func Register() error {
	v, ok := binding.Validator.Engine().(*validator.Validate)
	if !ok {
		return errors.New("gin binding validator is not *validator.Validate")
	}

	// Report the JSON field name ("full_name") rather than the Go field name
	// ("FullName"). The client sent JSON; the error must speak JSON.
	v.RegisterTagNameFunc(func(fld reflect.StructField) string {
		name := strings.SplitN(fld.Tag.Get("json"), ",", 2)[0]
		if name == "-" || name == "" {
			return fld.Name
		}
		return name
	})

	if err := v.RegisterValidation("password", validatePassword); err != nil {
		return err
	}
	if err := v.RegisterValidation("notblank", validateNotBlank); err != nil {
		return err
	}
	return nil
}

// validatePassword checks composition only. Length is expressed with the
// standard min/max tags so the limits stay visible in the struct definition,
// and the authoritative check still happens in the domain.
func validatePassword(fl validator.FieldLevel) bool {
	s := fl.Field().String()
	var hasUpper, hasLower, hasDigit bool
	for _, r := range s {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	return hasUpper && hasLower && hasDigit
}

// validateNotBlank rejects strings that are only whitespace, which `required`
// alone allows.
func validateNotBlank(fl validator.FieldLevel) bool {
	return strings.TrimSpace(fl.Field().String()) != ""
}

// Translate converts a validator error into the transport-neutral application
// error. The HTTP layer then renders it; nothing above this function needs to
// know that go-playground/validator exists.
func Translate(err error) *apperr.Error {
	var ve validator.ValidationErrors
	if !errors.As(err, &ve) {
		return apperr.Validation(apperr.CodeMalformedBody, "Request body could not be parsed").
			WithCause(err)
	}

	appErr := apperr.Validation(apperr.CodeValidation, "One or more fields failed validation")
	for _, fe := range ve {
		appErr.Details = append(appErr.Details, apperr.FieldError{
			Field: fe.Field(),
			Rule:  fe.Tag(),
			Param: fe.Param(),
		})
	}
	return appErr
}
