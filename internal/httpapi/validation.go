package httpapi

import (
	"github.com/go-playground/validator/v10"
	"reflect"
	"strings"
)

type structValidator struct{ validate *validator.Validate }

func newValidator() *structValidator {
	v := validator.New(validator.WithRequiredStructEnabled())
	v.RegisterTagNameFunc(func(field reflect.StructField) string {
		name := strings.SplitN(field.Tag.Get("json"), ",", 2)[0]
		if name == "-" {
			return ""
		}
		return name
	})
	return &structValidator{v}
}

func (v *structValidator) Validate(out any) error { return v.validate.Struct(out) }
