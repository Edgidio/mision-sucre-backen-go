package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caarlos0/env/v11"
	"github.com/gofiber/fiber/v3"
	"github.com/joho/godotenv"
	"github.com/valyala/fasthttp"
	"mision-sucre/server/internal/auth"
	"mision-sucre/server/internal/config"
)

type fakeDB struct{ err error }

func (d fakeDB) Ping(context.Context) error { return d.err }

func testConfig(t *testing.T) config.Config {
	t.Helper()
	values, err := godotenv.Read("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	values["DB_PASSWORD"] = "test-password"
	values["JWT_SECRET_BASE64"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32))
	cfg, err := env.ParseAsWithOptions[config.Config](env.Options{Environment: values})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func testApp(t *testing.T, cfg config.Config, db Database) *fiber.App {
	t.Helper()
	app, err := New(cfg, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Shutdown() })
	return app
}

func request(t *testing.T, app *fiber.App, method, path, token, origin, body string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func TestAuthenticationAndRoles(t *testing.T) {
	cfg := testConfig(t)
	app := testApp(t, cfg, fakeDB{})
	key, _ := cfg.SigningKey()
	svc := auth.NewTokens(key, cfg.JWTIssuer, cfg.JWTAudience, cfg.JWTTTL)
	admin, _ := svc.Issue("admin-1", "admin")
	student, _ := svc.Issue("student-1", "student")
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"missing", "", 401}, {"invalid", "bad", 401}, {"student", student, 403}, {"admin", admin, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := request(t, app, "GET", "/api/v1/admin/session", tc.token, "", "")
			if res.StatusCode != tc.want {
				t.Fatalf("got %d, want %d", res.StatusCode, tc.want)
			}
		})
	}
}

func TestHealthCORSAndErrorRedaction(t *testing.T) {
	cfg := testConfig(t)
	app := testApp(t, cfg, fakeDB{errors.New("password=must-not-leak")})
	for path, want := range map[string]int{"/api/v1/health/live": 200, "/api/v1/health/ready": 503, "/missing": 404} {
		res := request(t, app, "GET", path, "", "http://localhost:4322", "")
		if res.StatusCode != want {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
		if res.Header.Get("Access-Control-Allow-Origin") != "http://localhost:4322" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("missing security headers")
		}
		body, _ := io.ReadAll(res.Body)
		if strings.Contains(string(body), "must-not-leak") {
			t.Fatal("secret leaked")
		}
	}
	res := request(t, app, "GET", "/api/v1/health/live", "", "https://untrusted.example", "")
	if res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("untrusted origin allowed")
	}
}

func TestRateLimit(t *testing.T) {
	cfg := testConfig(t)
	cfg.RateLimitMax = 2
	app := testApp(t, cfg, fakeDB{})
	for _, want := range []int{401, 401, 429} {
		res := request(t, app, "GET", "/api/v1/admin/session", "", "", "")
		if res.StatusCode != want {
			t.Fatalf("got %d, want %d", res.StatusCode, want)
		}
	}
}

func TestBindingValidationAndRecovery(t *testing.T) {
	cfg := testConfig(t)
	app := testApp(t, cfg, fakeDB{})
	// These routes only exist in tests; the scaffold exposes no public write endpoint.
	app.Post("/test/validate", func(c fiber.Ctx) error {
		var payload struct {
			Email string `json:"email" validate:"required,email"`
		}
		if err := c.Bind().JSON(&payload); err != nil {
			return err
		}
		return c.SendStatus(204)
	})
	app.Get("/test/panic", func(c fiber.Ctx) error { panic("private implementation detail") })
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"email":"persona@example.com"}`, 204}, {`{"email":"invalid"}`, 422}, {`{`, 400},
	} {
		res := request(t, app, "POST", "/test/validate", "", "", tc.body)
		if res.StatusCode != tc.want {
			t.Fatalf("got %d, want %d", res.StatusCode, tc.want)
		}
	}
	// App.Test reports transport rejection as an error before routing the body.
	_, err := app.Test(httptest.NewRequest("POST", "/test/validate", strings.NewReader(strings.Repeat("x", cfg.BodyLimit+1))))
	if !errors.Is(err, fasthttp.ErrBodyTooLarge) {
		t.Fatalf("oversized body was not rejected: %v", err)
	}
	res := request(t, app, "GET", "/test/panic", "", "", "")
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 500 || strings.Contains(string(body), "private implementation") {
		t.Fatal("panic not handled safely")
	}
}
