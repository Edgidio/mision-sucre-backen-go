package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/joho/godotenv"
	"mision-sucre/server/internal/auth"
	"mision-sucre/server/internal/config"
	"mision-sucre/server/internal/database"
)

func TestRecoveryEmailMask(t *testing.T) {
	for email, want := range map[string]string{"mariana@gmail.com": "mari***@g***.com", "abc@uni.edu.ve": "ab***@u***.ve", "a@x.io": "***@***.io", "bad": "***@***", "joséana@example.com": "josé***@e***.com"} {
		if got := maskRecoveryEmail(email); got != want {
			t.Errorf("mask: got %s, want %s", got, want)
		}
	}
	var body bytes.Buffer
	if err := passwordResetTemplate.Execute(&body, struct {
		Name, Link string
		Minutes    int
	}{"<script>bad</script>", "https://example.com/restablecer-contrasena#token=test", 20}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body.String(), "<script>") || !strings.Contains(body.String(), "20 minutos") {
		t.Fatal("unsafe template or missing expiry")
	}
}

// Tests only disposable fixtures in development; never contacts the email provider.
func TestPasswordResetLifecycle(t *testing.T) {
	if os.Getenv("PASSWORD_RESET_INTEGRATION_TEST") != "1" {
		t.Skip("requires local migrated PostgreSQL")
	}
	values, err := godotenv.Read("../../.env")
	if err != nil {
		t.Fatal("cannot read local configuration")
	}
	cfg, err := env.ParseAsWithOptions[config.Config](env.Options{Environment: values})
	if err != nil || cfg.Environment != "development" {
		t.Fatal("requires development configuration")
	}
	ctx := context.Background()
	pool, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	id := uuid.NewString()
	email := "recovery-" + id + "@example.invalid"
	var nationalID string
	err = pool.QueryRow(ctx, `INSERT INTO auth_users(id,username,email,first_name,last_name,password_hash,role_name,active,national_id_number) SELECT $1,$2,$3,'Recovery','Test',repeat('x',60),'student',true,n::text FROM generate_series(999980000,999989999) n WHERE NOT EXISTS(SELECT 1 FROM auth_users WHERE national_id_number=n::text) AND NOT EXISTS(SELECT 1 FROM student_admission_applications WHERE national_id_number=n::text) LIMIT 1 RETURNING national_id_number`, id, "test-"+id[:20], email).Scan(&nationalID)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM auth_users WHERE id=$1`, id)
	cfg.ResendAPIKey = "mock-only"
	cfg.PublicURL = "https://university.example"
	cfg.BcryptCost = 10
	cfg.PasswordResetRateLimit = 40
	h := &loginHandler{cfg: cfg, db: pool, key: []byte(id)}
	for _, item := range []struct{ scope, value string }{{"password_reset_ip", "0.0.0.0"}, {"password_reset_email", nationalID}, {"password_reset_email", "00000"}, {"password_reset_confirm", "0.0.0.0"}} {
		defer pool.Exec(ctx, `DELETE FROM auth_login_rate_buckets WHERE scope=$1 AND fingerprint=$2`, item.scope, h.fingerprint(item.scope+":"+item.value))
	}
	sends := 0
	reject := false
	var raw string
	h.client = &http.Client{Transport: mailTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.resend.com/emails" || r.Header.Get("Authorization") != "Bearer mock-only" {
			t.Fatal("unexpected external call")
		}
		var payload struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		raw = strings.Fields(strings.Split(payload.Text, "#token=")[1])[0]
		sends++
		status := 200
		if reject {
			status = 503
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"id":"test"}`)), Header: make(http.Header)}, nil
	})}
	app := fiber.New()
	app.Post("/request", h.forgotPassword)
	app.Post("/reset", h.resetPassword)
	post := func(path string, payload map[string]string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest("POST", path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data)
	}
	status, body := post("/request", map[string]string{"national_id": nationalID})
	if status != 200 || sends != 1 || !strings.Contains(body, "reco***@e***.invalid") || strings.Contains(body, email) || strings.Contains(body, raw) {
		t.Fatal("request failed or exposed full email/token")
	}
	first := raw
	if sent, err := h.sendPasswordReset(ctx, email); err != nil || sent || sends != 1 {
		t.Fatal("cooldown failed")
	}
	pool.Exec(ctx, `UPDATE auth_password_resets SET last_sent_at=now()-interval '2 minutes' WHERE user_id=$1`, id)
	reject = true
	if _, err := h.sendPasswordReset(ctx, email); err == nil {
		t.Fatal("delivery failure ignored")
	}
	var saved []byte
	pool.QueryRow(ctx, `SELECT token_hash FROM auth_password_resets WHERE user_id=$1`, id).Scan(&saved)
	digest := sha256.Sum256([]byte(first))
	if !bytes.Equal(saved, digest[:]) {
		t.Fatal("failed delivery replaced valid token")
	}
	reject = false
	if sent, err := h.sendPasswordReset(ctx, email); err != nil || !sent {
		t.Fatal("resend failed")
	}
	latest := raw
	reset := func(token, password, confirmation string) int {
		s, _ := post("/reset", map[string]string{"token": token, "password": password, "confirm_password": confirmation})
		return s
	}
	if reset(first, "Nueva123", "Nueva123") != 422 {
		t.Fatal("replaced token accepted")
	}
	if reset(latest, "Nueva123", "different") != 422 || reset(latest, "1234567", "1234567") != 422 || reset(latest, strings.Repeat("a", 73), strings.Repeat("a", 73)) != 422 {
		t.Fatal("password validation failed")
	}
	pool.Exec(ctx, `UPDATE auth_password_resets SET expires_at=now()-interval '1 second' WHERE user_id=$1`, id)
	if reset(latest, "Nueva123", "Nueva123") != 422 {
		t.Fatal("expired token accepted")
	}
	pool.Exec(ctx, `UPDATE auth_password_resets SET expires_at=now()+interval '20 minutes' WHERE user_id=$1`, id)
	pool.Exec(ctx, `INSERT INTO auth_sessions(id,user_id,expires_at,selected_role) VALUES($1,$2,now()+interval '10 minutes','student')`, uuid.NewString(), id)
	const newPassword = "Frase larga ' OR 1=1; --"
	if reset(latest, newPassword, newPassword) != 200 || reset(latest, "Otra1234", "Otra1234") != 422 {
		t.Fatal("reset or replay prevention failed")
	}
	var passwordHash string
	var live int
	pool.QueryRow(ctx, `SELECT password_hash FROM auth_users WHERE id=$1`, id).Scan(&passwordHash)
	pool.QueryRow(ctx, `SELECT count(*) FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NULL`, id).Scan(&live)
	if !auth.CheckPassword(passwordHash, newPassword) || auth.CheckPassword(passwordHash, "previous") || live != 0 {
		t.Fatal("password/session reset failed")
	}
	var role string
	if err := pool.QueryRow(ctx, `SELECT role_name FROM auth_user_roles WHERE user_id=$1`, id).Scan(&role); err != nil || role != "student" {
		t.Fatal("SQL-like password modified account roles")
	}
	if sent, err := h.sendPasswordReset(ctx, email); err != nil || !sent {
		t.Fatal("second reset setup failed")
	}
	latest = raw
	pool.Exec(ctx, `UPDATE auth_users SET active=false WHERE id=$1`, id)
	if reset(latest, "Nueva456", "Nueva456") != 422 {
		t.Fatal("disabled account reset accepted")
	}
	before := sends
	if sent, err := h.sendPasswordReset(ctx, email); err != nil || sent || sends != before {
		t.Fatal("inactive account sent email")
	}
	status, body = post("/request", map[string]string{"national_id": "00000"})
	if status != 200 || strings.Contains(body, email) || sends != before {
		t.Fatal("unknown ID response incorrect")
	}
	h.cfg.PasswordResetRateLimit = 1
	if s, _ := post("/request", map[string]string{"national_id": nationalID}); s != 429 {
		t.Fatal("request rate limit missing")
	}
	if reset(latest, "a", "a") != 429 {
		t.Fatal("confirmation rate limit missing")
	}
}
