package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/caarlos0/env/v11"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/joho/godotenv"
	"golang.org/x/crypto/bcrypt"
	"mision-sucre/server/internal/auth"
	"mision-sucre/server/internal/config"
	"mision-sucre/server/internal/database"
)

// Opt-in local integration suite. Resend and CAPTCHA never receive test data.
func TestAccountProfilesLifecycle(t *testing.T) {
	if os.Getenv("ACCOUNT_PROFILES_INTEGRATION_TEST") != "1" {
		t.Skip("requires migrated development database")
	}
	values, err := godotenv.Read("../../.env")
	if err != nil {
		t.Fatal("config unavailable")
	}
	cfg, err := env.ParseAsWithOptions[config.Config](env.Options{Environment: values})
	if err != nil || cfg.Environment != "development" {
		t.Fatal("development only")
	}
	ctx := context.Background()
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := []byte(uuid.NewString())
	cfg.LoginRateLimit = 100
	cfg.IPInfoToken = ""
	h := &loginHandler{cfg: cfg, db: db, key: key, tokens: auth.NewTokens(key, cfg.JWTIssuer, cfg.JWTAudience, cfg.JWTTTL), client: &http.Client{Transport: mailTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "www.google.com" {
			t.Fatal("unexpected outbound request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"success":true,"hostname":"testkey.google.com"}`)), Header: make(http.Header)}, nil
	})}}
	app := fiber.New()
	h.register(app)
	app.Get("/student", h.tokens.RequireSession(db, cfg.SessionCookieName), auth.RequireRole("student"), func(c fiber.Ctx) error { return c.SendStatus(200) })
	app.Get("/professor", h.tokens.RequireSession(db, cfg.SessionCookieName), auth.RequireRole("professor"), func(c fiber.Ctx) error { return c.SendStatus(200) })
	suffix := uuid.NewString()
	id := uuid.NewString()
	email := "profile-" + suffix + "@example.invalid"
	username := "profile-" + suffix[:16]
	hash, _ := bcrypt.GenerateFromPassword([]byte("test123"), 10)
	var number string
	err = db.QueryRow(ctx, `SELECT n::text FROM generate_series(999980000,999989999) n WHERE NOT EXISTS(SELECT 1 FROM auth_users WHERE national_id_number=n::text) AND NOT EXISTS(SELECT 1 FROM student_admission_applications WHERE national_id_number=n::text) LIMIT 1`).Scan(&number)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(ctx, `INSERT INTO auth_users(id,username,email,first_name,last_name,password_hash,role_name,active,national_id_number) VALUES($1,$2,$3,'Profile','Test',$4,'student',true,$5)`, id, username, email, string(hash), number)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		db.Exec(ctx, `DELETE FROM auth_role_changes WHERE user_id=$1`, id)
		db.Exec(ctx, `DELETE FROM auth_login_attempts WHERE user_id=$1 OR attempted_identifier=ANY($2)`, id, []string{number, email, username})
		db.Exec(ctx, `DELETE FROM auth_users WHERE id=$1`, id)
		for _, scope := range []string{"ip", "availability"} {
			db.Exec(ctx, `DELETE FROM auth_login_rate_buckets WHERE scope=$1 AND fingerprint=$2`, scope, h.fingerprint(scope+":0.0.0.0"))
		}
		for _, value := range []string{number, email, username} {
			db.Exec(ctx, `DELETE FROM auth_login_rate_buckets WHERE scope='identifier' AND fingerprint=$1`, h.fingerprint("identifier:"+value))
		}
	}()
	call := func(method, path, body, cookie string) (int, map[string]any, string) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			r.Header.Set("Cookie", cfg.SessionCookieName+"="+cookie)
		}
		resp, err := app.Test(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var payload map[string]any
		json.NewDecoder(resp.Body).Decode(&payload)
		raw := ""
		for _, c := range resp.Cookies() {
			if c.Name == cfg.SessionCookieName {
				raw = c.Value
			}
		}
		return resp.StatusCode, payload, raw
	}
	login := func(identifier string) (int, map[string]any, string) {
		b, _ := json.Marshal(map[string]string{"identifier": identifier, "password": "test123", "recaptcha_token": "mock"})
		return call("POST", "/api/v1/auth/login", string(b), "")
	}
	code, payload, studentCookie := login(number)
	if code != 200 || payload["data"].(map[string]any)["role"] != "student" {
		t.Fatal("national ID login failed")
	}
	if code, _, _ = login(email); code != 401 {
		t.Fatal("email login accepted")
	}
	if code, _, _ = login(username); code != 401 {
		t.Fatal("student username login accepted")
	}
	if code, _, _ = call("POST", "/api/v1/auth/profile", `{"role":"super_admin"}`, studentCookie); code != 403 {
		t.Fatal("unassigned role accepted")
	}
	if code, _, _ = call("PUT", "/api/v1/super-admin/accounts/"+id+"/roles", `{"roles":["professor"]}`, studentCookie); code != 403 {
		t.Fatal("student granted roles")
	}
	var adminID string
	if err = db.QueryRow(ctx, `SELECT user_id::text FROM auth_user_roles WHERE role_name='super_admin' LIMIT 1`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	adminCookie, sessionID, err := h.tokens.IssueSession(adminID, "super_admin")
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(ctx, `INSERT INTO auth_sessions(id,user_id,expires_at,selected_role) VALUES($1,$2,now()+interval '1 minute','super_admin')`, sessionID, adminID)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Exec(ctx, `DELETE FROM auth_sessions WHERE id=$1`, sessionID)
	if code, _, _ = call("GET", "/api/v1/super-admin/accounts", "", studentCookie); code != 403 {
		t.Fatal("student could list accounts")
	}
	code, payload, _ = call("GET", "/api/v1/super-admin/accounts?q="+number, "", adminCookie)
	if code != 200 || len(payload["data"].([]any)) != 1 || payload["data"].([]any)[0].(map[string]any)["id"] != id {
		t.Fatal("account search failed")
	}
	if code, _, _ = call("PUT", "/api/v1/super-admin/accounts/"+id+"/roles", `{"roles":["super_admin"]}`, adminCookie); code != 400 {
		t.Fatal("privileged grant accepted")
	}
	if code, _, _ = call("PUT", "/api/v1/super-admin/accounts/"+id+"/roles", `{"roles":["student","professor"]}`, adminCookie); code != 200 {
		t.Fatal("academic grant failed")
	}
	code, payload, multiCookie := login(number)
	if code != 200 || payload["data"].(map[string]any)["role"] != "choose_profile" {
		t.Fatal("multi-profile login failed")
	}
	if code, _, _ = call("GET", "/student", "", multiCookie); code != 403 {
		t.Fatal("unselected profile authorized")
	}
	if code, _, _ = call("POST", "/api/v1/auth/profile", `{"role":"professor"}`, multiCookie); code != 200 {
		t.Fatal("profile switch failed")
	}
	if code, _, _ = call("GET", "/professor", "", multiCookie); code != 200 {
		t.Fatal("selected profile denied")
	}
	if code, _, _ = call("GET", "/student", "", multiCookie); code != 403 {
		t.Fatal("mixed profile permissions")
	}
	if code, _, _ = call("PUT", "/api/v1/super-admin/accounts/"+id+"/roles", `{"roles":["student"]}`, adminCookie); code != 200 {
		t.Fatal("removal failed")
	}
	if code, _, _ = call("GET", "/professor", "", multiCookie); code != 403 {
		t.Fatal("removed role still authorized")
	}
	if code, _, _ = call("POST", "/api/v1/auth/profile", `{"role":"student"}`, multiCookie); code != 200 {
		t.Fatal("remaining profile unavailable")
	}
	if code, _, _ = call("PUT", "/api/v1/super-admin/accounts/"+id+"/roles", `{"roles":[]}`, adminCookie); code != 422 {
		t.Fatal("last profile removed")
	}
	var changes int
	db.QueryRow(ctx, `SELECT count(*) FROM auth_role_changes WHERE user_id=$1 AND actor_id=$2`, id, adminID).Scan(&changes)
	if changes != 2 {
		t.Fatal("role audit missing")
	}
	for _, field := range []string{"cedula", "email"} {
		value := number
		if field == "email" {
			value = email
		}
		b, _ := json.Marshal(map[string]string{"field": field, "value": value})
		code, payload, _ = call("POST", "/api/v1/admissions/availability", string(b), "")
		if code != 200 || payload["data"].(map[string]any)["available"] != false {
			t.Fatal("duplicate check failed")
		}
	}
	cfg.AvailabilityRateLimit = 1
	h.cfg = cfg
	if code, _, _ = call("POST", "/api/v1/admissions/availability", `{"field":"email","value":"unused@example.invalid"}`, ""); code != 429 {
		t.Fatal("availability limit failed")
	}
	db.Exec(ctx, `UPDATE auth_users SET active=false WHERE id=$1`, id)
	if code, _, _ = call("GET", "/student", "", studentCookie); code != 401 {
		t.Fatal("inactive account authorized")
	}
	if code, _, _ = login(number); code != 401 {
		t.Fatal("inactive account logged in")
	}
	// Accounts without an ID cannot use the retired username login, even when
	// a stale client sends the old flag. Completing their ID enables normal login.
	if _, err = db.Exec(ctx, `UPDATE auth_users SET active=true,national_id_number=NULL,role_name='professor' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	legacyBody, _ := json.Marshal(map[string]any{"identifier": username, "password": "test123", "recaptcha_token": "mock", "legacy_access": true})
	if code, _, _ = call("POST", "/api/v1/auth/login", string(legacyBody), ""); code != 401 {
		t.Fatal("retired username login accepted without national ID")
	}
	idBody, _ := json.Marshal(map[string]string{"national_id": number})
	if code, _, _ = call("PUT", "/api/v1/super-admin/accounts/"+id+"/national-id", string(idBody), studentCookie); code != 403 {
		t.Fatal("identity assignment was not protected")
	}
	if code, _, _ = call("PUT", "/api/v1/super-admin/accounts/"+id+"/national-id", string(idBody), adminCookie); code != 200 {
		t.Fatal("legacy ID completion failed")
	}
	if code, _, _ = call("POST", "/api/v1/auth/login", string(legacyBody), ""); code != 401 {
		t.Fatal("legacy login still allowed after migration")
	}
	if code, _, _ = login(number); code != 200 {
		t.Fatal("migrated account cannot login")
	}
}
