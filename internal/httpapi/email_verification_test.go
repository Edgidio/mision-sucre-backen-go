package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	"mision-sucre/server/internal/config"
	"mision-sucre/server/internal/database"
)

type mailTransport func(*http.Request) (*http.Response, error)

func (f mailTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVerificationTokenAndTemplate(t *testing.T) {
	a, hash, err := verificationToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := verificationToken()
	decoded, err := base64.RawURLEncoding.DecodeString(a)
	want := sha256.Sum256([]byte(a))
	if err != nil || len(decoded) != 32 || a == b || !bytes.Equal(hash, want[:]) {
		t.Fatal("invalid token entropy or digest")
	}
	var out bytes.Buffer
	if err := verificationTemplate.Execute(&out, struct {
		Name, Link string
		Minutes    int
	}{"<script>attack</script>", "https://university.example/verificar-correo#token=" + a, 20}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "<script>") || !strings.Contains(out.String(), "20 minutos") {
		t.Fatal("unsafe template or missing expiration")
	}
}

// Explicit opt-in: uses local PostgreSQL, mocks Resend and removes its own fixtures.
func TestVerificationLifecycle(t *testing.T) {
	if os.Getenv("VERIFICATION_INTEGRATION_TEST") != "1" {
		t.Skip("requires local migrated database")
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
	email := "verification-" + id + "@example.invalid"
	_, err = pool.Exec(ctx, `INSERT INTO auth_users(id,username,email,first_name,last_name,password_hash,role_name,active) VALUES($1,$2,$3,'Test','Verification',repeat('x',60),'student',false)`, id, "test-"+id[:20], email)
	if err != nil {
		t.Fatal("cannot create fixture")
	}
	defer pool.Exec(ctx, `DELETE FROM auth_users WHERE id=$1`, id)
	// Use a free national ID without touching existing applicants.
	_, err = pool.Exec(ctx, `INSERT INTO student_admission_applications(user_id,national_id,national_id_type,national_id_number,birth_date,gender,phone,address,previous_degree,graduation_year,graduation_institution,program_interest) SELECT $1,'E'||n::text,'E',n::text,'2000-01-01','masculino','04120000000','Test','bachiller',2018,'Test','informatica' FROM generate_series(999990000,999999999) n WHERE NOT EXISTS(SELECT 1 FROM student_admission_applications WHERE national_id_number=n::text) LIMIT 1`, id)
	if err != nil {
		t.Fatal("cannot create admission fixture")
	}
	defer pool.Exec(ctx, `DELETE FROM student_admission_applications WHERE user_id=$1`, id)
	defer pool.Exec(ctx, `DELETE FROM user_notifications WHERE href IN (SELECT '/admin/dashboard/nuevo-ingreso?solicitud='||id::text FROM student_admission_applications WHERE user_id=$1)`, id)
	cfg.ResendAPIKey = "test-only"
	cfg.PublicURL = "https://university.example"
	cfg.VerificationTTL = 20 * time.Minute
	cfg.VerificationCooldown = time.Minute
	sends := 0
	reject := false
	var raw string
	h := &loginHandler{cfg: cfg, db: pool, key: []byte("verification-test-key")}
	h.client = &http.Client{Transport: mailTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.resend.com/emails" || r.Header.Get("Authorization") != "Bearer test-only" || r.Header.Get("Idempotency-Key") == "" {
			t.Fatal("invalid mail request")
		}
		var body struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		raw = strings.Fields(strings.Split(body.Text, "#token=")[1])[0]
		sends++
		status := 200
		if reject {
			status = 403
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"id":"test"}`)), Header: make(http.Header)}, nil
	})}
	sent, err := h.sendVerification(ctx, email)
	if err != nil || !sent {
		t.Fatal("initial send failed")
	}
	first := raw
	sent, err = h.sendVerification(ctx, email)
	if err != nil || sent || sends != 1 {
		t.Fatal("cooldown failed")
	}
	pool.Exec(ctx, `UPDATE auth_email_verifications SET last_sent_at=now()-interval '2 minutes' WHERE user_id=$1`, id)
	reject = true
	_, err = h.sendVerification(ctx, email)
	if err == nil {
		t.Fatal("provider error ignored")
	}
	var saved []byte
	pool.QueryRow(ctx, `SELECT token_hash FROM auth_email_verifications WHERE user_id=$1`, id).Scan(&saved)
	firstHash := sha256.Sum256([]byte(first))
	if !bytes.Equal(saved, firstHash[:]) {
		t.Fatal("failed send invalidated old token")
	}
	reject = false
	sent, err = h.sendVerification(ctx, email)
	if err != nil || !sent || first == raw {
		t.Fatal("resend failed")
	}
	latest := raw
	app := fiber.New()
	app.Post("/confirm", h.confirmVerification)
	defer pool.Exec(ctx, `DELETE FROM auth_login_rate_buckets WHERE scope='verification_confirm' AND fingerprint=$1`, h.fingerprint("verification_confirm:0.0.0.0"))
	confirm := func(token string) int {
		t.Helper()
		req := httptest.NewRequest("POST", "/confirm", strings.NewReader(`{"token":"`+token+`"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if confirm(first) != 422 {
		t.Fatal("replaced token accepted")
	}
	pool.Exec(ctx, `UPDATE auth_email_verifications SET expires_at=now()-interval '1 second' WHERE user_id=$1`, id)
	if confirm(latest) != 422 {
		t.Fatal("expired token accepted")
	}
	pool.Exec(ctx, `UPDATE auth_email_verifications SET expires_at=now()+interval '20 minutes' WHERE user_id=$1`, id)
	if confirm(latest) != 200 || confirm(latest) != 422 {
		t.Fatal("confirmation or replay protection failed")
	}
	var active, verified bool
	var status string
	err = pool.QueryRow(ctx, `SELECT u.active,u.email_verified_at IS NOT NULL,a.status FROM auth_users u JOIN student_admission_applications a ON a.user_id=u.id WHERE u.id=$1`, id).Scan(&active, &verified, &status)
	if err != nil || !active || !verified || status != "submitted" {
		t.Fatal("account and admission not updated atomically")
	}
	sent, err = h.sendVerification(ctx, email)
	if err != nil || sent {
		t.Fatal("verified account sent again")
	}
}
