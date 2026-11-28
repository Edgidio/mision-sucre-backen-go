package httpapi

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"mision-sucre/server/internal/config"
)

type captchaTransport func(*http.Request) (*http.Response, error)

func (f captchaTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRecaptchaVerificationHostnameBoundary(t *testing.T) {
	const testSecret = "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe"
	for _, tc := range []struct {
		name, environment, secret, body string
		want                            bool
	}{
		{"official development test response", "development", testSecret, `{"success":true,"hostname":"testkey.google.com"}`, true},
		{"test hostname rejected in production", "production", testSecret, `{"success":true,"hostname":"testkey.google.com"}`, false},
		{"test hostname rejected for real secret", "development", "custom-secret", `{"success":true,"hostname":"testkey.google.com"}`, false},
		{"failed challenge still rejected", "development", testSecret, `{"success":false,"hostname":"testkey.google.com"}`, false},
		{"configured production hostname", "production", "custom-secret", `{"success":true,"hostname":"university.example"}`, true},
		{"unrecognized hostname rejected", "production", "custom-secret", `{"success":true,"hostname":"other.example"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := loginHandler{cfg: config.Config{Environment: tc.environment, RecaptchaSecret: tc.secret, RecaptchaHosts: []string{"university.example"}}, client: &http.Client{Transport: captchaTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPost || r.URL.Host != "www.google.com" {
					t.Fatal("unexpected verification request")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header)}, nil
			})}}
			got, err := h.verifyRecaptcha(context.Background(), "challenge-token", "127.0.0.1")
			if err != nil || got != tc.want {
				t.Fatalf("got %v, error %v; want %v", got, err, tc.want)
			}
		})
	}
}
