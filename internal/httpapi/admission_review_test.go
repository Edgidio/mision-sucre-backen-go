package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/caarlos0/env/v11"
	ws "github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/joho/godotenv"
	"io"
	"mision-sucre/server/internal/auth"
	"mision-sucre/server/internal/config"
	"mision-sucre/server/internal/database"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAdmissionTransitions(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		ok       bool
	}{
		{"pending_email_verification", "accepted", false}, {"submitted", "accepted", false},
		{"submitted", "under_review", true}, {"under_review", "corrections_requested", true},
		{"under_review", "accepted", true}, {"under_review", "rejected", true},
		{"accepted", "under_review", true}, {"accepted", "accepted", false},
		{"corrections_requested", "accepted", false}, {"rejected", "submitted", false},
	} {
		if admissionTransition(tc.from, tc.to) != tc.ok {
			t.Errorf("invalid transition %s -> %s", tc.from, tc.to)
		}
	}
}

func TestAdmissionReviewAndNotifications(t *testing.T) {
	if os.Getenv("ADMISSION_REVIEW_INTEGRATION_TEST") != "1" {
		t.Skip("requires migrated local PostgreSQL")
	}
	values, err := godotenv.Read("../../.env")
	if err != nil {
		t.Fatal("missing local configuration")
	}
	cfg, err := env.ParseAsWithOptions[config.Config](env.Options{Environment: values})
	if err != nil || cfg.Environment != "development" {
		t.Fatal("requires development")
	}
	cfg.NotificationPollInterval = time.Second
	ctx := context.Background()
	db, err := database.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, _ := cfg.SigningKey()
	tokens := auth.NewTokens(key, cfg.JWTIssuer, cfg.JWTAudience, cfg.JWTTTL)
	h := &loginHandler{cfg: cfg, db: db, tokens: tokens, key: key}
	var ids []string
	defer func() {
		for _, id := range ids {
			db.Exec(ctx, `DELETE FROM auth_users WHERE id=$1`, id)
		}
	}()
	fixture := func(role string) (string, string, string) {
		t.Helper()
		id := uuid.NewString()
		ids = append(ids, id)
		_, err := db.Exec(ctx, `INSERT INTO auth_users(id,username,email,first_name,last_name,password_hash,role_name,active) VALUES($1,$2,$3,'Prueba','Ingreso',repeat('x',60),$4,true)`, id, "qa-"+id[:20], id+"@example.invalid", role)
		if err != nil {
			t.Fatal(err)
		}
		token, sid, err := tokens.IssueSession(id, role)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(ctx, `INSERT INTO auth_sessions(id,user_id,expires_at,selected_role) VALUES($1,$2,now()+interval '10 minutes',$3)`, sid, id, role)
		if err != nil {
			t.Fatal(err)
		}
		return id, token, sid
	}
	admin, adminToken, _ := fixture("admin")
	student, studentToken, studentSession := fixture("student")
	_, otherToken, _ := fixture("student")
	var admissionID string
	err = db.QueryRow(ctx, `INSERT INTO student_admission_applications(user_id,national_id,national_id_type,national_id_number,birth_date,gender,phone,address,previous_degree,graduation_year,graduation_institution,program_interest,status) SELECT $1,'E'||n::text,'E',n::text,'2000-01-01','masculino','04120000000','Prueba','bachiller',2018,'Prueba','informatica','submitted' FROM generate_series(999960000,999969999) n WHERE NOT EXISTS(SELECT 1 FROM student_admission_applications WHERE national_id_number=n::text) AND NOT EXISTS(SELECT 1 FROM auth_users WHERE national_id_number=n::text) LIMIT 1 RETURNING id::text`, student).Scan(&admissionID)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Exec(ctx, `DELETE FROM student_admission_applications WHERE id=$1`, admissionID)
	defer db.Exec(ctx, `DELETE FROM user_notifications WHERE href=$1`, "/admin/dashboard/nuevo-ingreso?solicitud="+admissionID)
	app := fiber.New()
	h.register(app)
	session := tokens.RequireSession(db, cfg.SessionCookieName)
	app.Get("/api/v1/admin/admissions", session, auth.RequireAnyRole("super_admin", "admin"), h.listAdmissions)
	defer app.Shutdown()
	call := func(method, path, token string, payload any) (int, []byte) {
		t.Helper()
		var body io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = strings.NewReader(string(b))
		}
		req := httptest.NewRequest(method, path, body)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}
	path := "/api/v1/admin/admissions/" + admissionID
	for _, tc := range []struct {
		token  string
		status int
	}{{"", 401}, {otherToken, 403}, {studentToken, 403}, {adminToken, 200}} {
		if code, _ := call("GET", path, tc.token, nil); code != tc.status {
			t.Fatalf("detail auth %d want %d", code, tc.status)
		}
	}
	if code, _ := call("GET", "/api/v1/me/admission", otherToken, nil); code != 404 {
		t.Fatal("student saw another admission")
	}
	if code, _ := call("GET", "/api/v1/me/admission", studentToken, nil); code != 200 {
		t.Fatal("own admission missing")
	}
	if code, b := call("GET", "/api/v1/admin/admissions?q=does-not-exist", adminToken, nil); code != 200 || !strings.Contains(string(b), `"total":0`) {
		t.Fatal("global search failed")
	}
	review := func(status, note string, version int) int {
		code, _ := call("POST", path+"/review", adminToken, map[string]any{"status": status, "note": note, "version": version})
		return code
	}
	if review("accepted", "", 1) != 422 {
		t.Fatal("skipped review")
	}
	// Exercise a real network WebSocket, using only disposable test identities.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go app.Listener(listener, fiber.ListenConfig{DisableStartupMessage: true})
	socketURL := "ws://" + listener.Addr().String() + "/api/v1/me/notifications/socket"
	headers := http.Header{"Origin": []string{cfg.Origins[0]}, "Cookie": []string{cfg.SessionCookieName + "=" + studentToken}}
	conn, _, err := ws.DefaultDialer.Dial(socketURL, headers)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var feed notificationFeed
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err = conn.ReadJSON(&feed); err != nil || len(feed.Items) != 0 {
		t.Fatal("initial socket snapshot failed", err)
	}
	if review("under_review", "Revisando datos", 1) != 200 {
		t.Fatal("review failed")
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err = conn.ReadJSON(&feed); err != nil || feed.Unread != 1 {
		t.Fatal("live delivery failed", err)
	}
	notificationID := feed.Items[0].ID
	if review("rejected", "Motivo", 1) != 409 {
		t.Fatal("stale version accepted")
	}
	if review("corrections_requested", "", 2) != 422 {
		t.Fatal("missing reason accepted")
	}
	if review("corrections_requested", "Corrige tu dirección", 2) != 200 {
		t.Fatal("correction request failed")
	}
	correction := map[string]any{"version": 3, "telefono": "04121111111", "municipio": "Tubores", "direccion": "Dirección corregida", "institucion_egreso": "Liceo de prueba", "año_graduacion": 2018, "programa_interes": "informatica", "titulo_obtenido": "bachiller", "motivacion": "Continuar mis estudios"}
	if code, _ := call("PUT", "/api/v1/me/admission", otherToken, correction); code != 404 {
		t.Fatal("other student edited admission")
	}
	if code, _ := call("PUT", "/api/v1/me/admission", studentToken, correction); code != 200 {
		t.Fatal("resubmission failed", code)
	}
	if code, _ := call("PUT", "/api/v1/me/admission", studentToken, correction); code != 409 {
		t.Fatal("resubmission replay accepted")
	}
	if review("under_review", "", 4) != 200 || review("accepted", "Bienvenido", 5) != 200 {
		t.Fatal("approval failed")
	}
	if review("under_review", "", 6) != 422 || review("under_review", "Revisar documento", 6) != 200 {
		t.Fatal("reopening rules failed")
	}
	var count int
	db.QueryRow(ctx, `SELECT count(*) FROM admission_reviews WHERE admission_id=$1`, admissionID).Scan(&count)
	if count != 6 {
		t.Fatalf("audit count %d", count)
	}
	db.QueryRow(ctx, `SELECT count(*) FROM user_notifications WHERE user_id=$1 AND role_name='admin' AND href=$2`, admin, "/admin/dashboard/nuevo-ingreso?solicitud="+admissionID).Scan(&count)
	if count != 1 {
		t.Fatal("staff notification missing")
	}
	if code, _ := call("PUT", fmt.Sprintf("/api/v1/me/notifications/%d/read", notificationID), otherToken, nil); code != 404 {
		t.Fatal("notification IDOR")
	}
	if code, _ := call("PUT", fmt.Sprintf("/api/v1/me/notifications/%d/read", notificationID), studentToken, nil); code != 204 {
		t.Fatal("mark read failed")
	}
	if code, b := call("GET", "/api/v1/me/notifications", otherToken, nil); code != 200 || strings.Contains(string(b), "Revisando") {
		t.Fatal("notification leaked")
	}
	headers.Set("Origin", "https://foreign.example")
	if bad, resp, err := ws.DefaultDialer.Dial(socketURL, headers); err == nil {
		bad.Close()
		t.Fatal("foreign origin accepted")
	} else if resp == nil || resp.StatusCode != 403 {
		t.Fatal("wrong origin response")
	}
	// A role change invalidates an established socket and prevents cross-profile delivery.
	db.Exec(ctx, `UPDATE auth_sessions SET selected_role=NULL WHERE id=$1`, studentSession)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		err = conn.ReadJSON(&feed)
		if err != nil {
			break
		}
	}
	if !ws.IsCloseError(err, 4401) {
		t.Fatal("socket did not close on profile change", err)
	}
}
