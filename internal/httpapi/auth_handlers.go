package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"mision-sucre/server/internal/auth"
	"mision-sucre/server/internal/config"
)

type loginRequest struct {
	Identifier     string `json:"identifier" validate:"required,max=254"`
	Password       string `json:"password" validate:"required,max=1024"`
	RecaptchaToken string `json:"recaptcha_token" validate:"required,max=4096"`
}

type loginHandler struct {
	cfg          config.Config
	db           *pgxpool.Pool
	tokens       *auth.Tokens
	key          []byte
	client       *http.Client
	socketMu     sync.Mutex
	socketCounts map[string]int
}

func (h *loginHandler) register(app *fiber.App) {
	authRoutes := app.Group("/api/v1/auth")
	authRoutes.Post("/login", h.login)
	authRoutes.Post("/forgot-password", h.forgotPassword)
	authRoutes.Post("/reset-password", h.resetPassword)
	session := h.tokens.RequireSession(h.db, h.cfg.SessionCookieName)
	h.registerNotifications(app, session)
	app.Get("/api/v1/me/admission", session, auth.RequireRole("student"), h.admissionDetail)
	app.Put("/api/v1/me/admission", session, auth.RequireRole("student"), h.correctAdmission)
	app.Get("/api/v1/admin/admissions/:id", session, auth.RequireAnyRole("admin", "super_admin"), h.admissionDetail)
	app.Post("/api/v1/admin/admissions/:id/review", session, auth.RequireAnyRole("admin", "super_admin"), h.reviewAdmission)
	authRoutes.Get("/session", session, h.currentSession)
	authRoutes.Post("/logout", session, h.logout)
	authRoutes.Post("/profile", session, h.selectProfile)
	app.Get("/api/v1/super-admin/accounts", session, auth.RequireRole("super_admin"), h.listAccounts)
	app.Put("/api/v1/super-admin/accounts/:id/roles", session, auth.RequireRole("super_admin"), h.updateAccountRoles)
	app.Put("/api/v1/super-admin/accounts/:id/national-id", session, auth.RequireRole("super_admin"), h.setAccountNationalID)
	app.Get("/api/v1/me/login-attempts", session, h.myAttempts)
	app.Get("/api/v1/super-admin/login-attempts", session, auth.RequireRole("super_admin"), h.allAttempts)
	h.registerAdmissionRoutes(app)
}

func (h *loginHandler) login(c fiber.Ctx) error {
	var in loginRequest
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	in.Identifier = strings.TrimSpace(strings.ToLower(in.Identifier))
	if len(in.Password) > 72 {
		return fiber.NewError(422, "La contraseña supera el límite permitido.")
	}
	ctx, cancel := context.WithTimeout(c.Context(), 8*time.Second)
	defer cancel()
	ip := c.IP()
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return fiber.ErrBadRequest
	}
	ua := c.Get(fiber.HeaderUserAgent)
	if len(ua) > 512 {
		ua = ua[:512]
	}

	allowed, err := h.consumeRate(ctx, "ip", ip)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	allowedIdentifier, err := h.consumeRate(ctx, "identifier", in.Identifier)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if !allowed || !allowedIdentifier {
		if err := h.recordAttempt(ctx, nil, in.Identifier, false, "rate_limited", parsedIP, ua); err != nil {
			return fiber.ErrServiceUnavailable
		}
		return c.Status(429).JSON(fiber.Map{"error": fiber.Map{"message": "Demasiados intentos. Espera unos minutos antes de volver a intentarlo."}})
	}
	validCaptcha, err := h.verifyRecaptcha(ctx, in.RecaptchaToken, ip)
	if err != nil {
		return c.Status(503).JSON(fiber.Map{"error": fiber.Map{"message": "No se pudo validar la verificación de seguridad. Inténtalo de nuevo."}})
	}
	if !validCaptcha {
		if err := h.recordAttempt(ctx, nil, in.Identifier, false, "captcha_failed", parsedIP, ua); err != nil {
			return fiber.ErrServiceUnavailable
		}
		return c.Status(401).JSON(fiber.Map{"error": fiber.Map{"message": "La verificación de seguridad no es válida. Completa el CAPTCHA nuevamente.", "fields": fiber.Map{"captcha": "Completa la verificación de seguridad nuevamente."}}})
	}
	var id, username, email, firstName, lastName, role, passwordHash string
	var active bool
	err = h.db.QueryRow(ctx, `SELECT id::text,username,email,first_name,last_name,role_name,password_hash,active FROM auth_users WHERE national_id_number=$1`, in.Identifier).Scan(&id, &username, &email, &firstName, &lastName, &role, &passwordHash, &active)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fiber.ErrServiceUnavailable
	}
	if errors.Is(err, pgx.ErrNoRows) || !active || !auth.CheckPassword(passwordHash, in.Password) {
		var userID any
		if id != "" {
			userID = id
		}
		if err := h.recordAttempt(ctx, userID, in.Identifier, false, "invalid_credentials", parsedIP, ua); err != nil {
			return fiber.ErrServiceUnavailable
		}
		return c.Status(401).JSON(fiber.Map{"error": fiber.Map{"message": "Cédula o contraseña incorrectas, o cuenta pendiente de confirmación."}})
	}
	roles, err := h.accountRoles(ctx, id)
	if err != nil || len(roles) == 0 {
		return fiber.ErrServiceUnavailable
	}
	role = "choose_profile"
	if len(roles) == 1 {
		role = roles[0]
	}
	raw, sessionID, err := h.tokens.IssueSession(id, role)
	if err != nil {
		return fiber.ErrInternalServerError
	}
	parsedSession, err := uuid.Parse(sessionID)
	if err != nil {
		return fiber.ErrInternalServerError
	}
	meta := h.lookupNetwork(ctx, parsedIP)
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	// Serialize with password reset: an old-password login cannot create a session after reset.
	var currentHash string
	var currentActive bool
	if err = tx.QueryRow(ctx, `SELECT password_hash,active FROM auth_users WHERE id=$1 FOR UPDATE`, id).Scan(&currentHash, &currentActive); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if !currentActive || currentHash != passwordHash {
		return fiber.ErrUnauthorized
	}
	if _, err = tx.Exec(ctx, `INSERT INTO auth_sessions(id,user_id,expires_at,selected_role) VALUES($1,$2,now()+$3::interval,NULLIF($4,'choose_profile'))`, parsedSession, id, h.cfg.JWTTTL.String(), role); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE auth_users SET last_login_at=now(),updated_at=now() WHERE id=$1`, id); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = insertAttempt(ctx, tx, &id, username, in.Identifier, true, "", parsedIP, ua, meta); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return fiber.ErrServiceUnavailable
	}
	c.Cookie(&fiber.Cookie{Name: h.cfg.SessionCookieName, Value: raw, Path: "/", HTTPOnly: true, Secure: h.cfg.Environment == "production", SameSite: "Strict", MaxAge: int(h.cfg.JWTTTL.Seconds()), Expires: time.Now().Add(h.cfg.JWTTTL)})
	return c.JSON(fiber.Map{"data": fiber.Map{"user": fiber.Map{"id": id, "username": username, "email": email, "first_name": firstName, "last_name": lastName, "role": role}, "role": role, "roles": roles, "redirect_path": redirectForRole(role)}})
}

func redirectForRole(role string) string {
	switch role {
	case "choose_profile":
		return "/elegir-perfil"
	case "super_admin", "admin":
		return "/admin/dashboard"
	case "professor":
		return "/profesor/dashboard"
	case "student", "alumno":
		return "/alumno/dashboard"
	default:
		return ""
	}
}

func (h *loginHandler) verifyRecaptcha(ctx context.Context, token, remoteIP string) (bool, error) {
	form := url.Values{"secret": {h.cfg.RecaptchaSecret}, "response": {token}}
	if ip := net.ParseIP(remoteIP); ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
		form.Set("remoteip", ip.String())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.google.com/recaptcha/api/siteverify", strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := h.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var result struct {
		Success  bool   `json:"success"`
		Hostname string `json:"hostname"`
	}
	if resp.StatusCode != 200 {
		return false, errors.New("captcha provider unavailable")
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&result); err != nil {
		return false, err
	}
	if !result.Success {
		return false, nil
	}
	// Google's official v2 test keys return this hostname instead of localhost.
	// Accept it only with the public test secret in a non-production test setup.
	if result.Hostname == "testkey.google.com" {
		return (h.cfg.Environment == "development" || h.cfg.Environment == "test") &&
			h.cfg.RecaptchaSecret == "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe", nil
	}
	for _, host := range h.cfg.RecaptchaHosts {
		if strings.EqualFold(result.Hostname, host) {
			return true, nil
		}
	}
	return false, nil
}

func (h *loginHandler) fingerprint(value string) []byte {
	mac := hmac.New(sha256.New, h.key)
	mac.Write([]byte(value))
	return mac.Sum(nil)
}

func (h *loginHandler) consumeRate(ctx context.Context, scope, value string) (bool, error) {
	fingerprint := h.fingerprint(scope + ":" + value)
	window, limit := h.cfg.LoginRateWindow, h.cfg.LoginRateLimit
	if scope == "availability" {
		window, limit = h.cfg.AvailabilityRateWindow, h.cfg.AvailabilityRateLimit
	}
	if strings.HasPrefix(scope, "password_reset_") {
		window, limit = h.cfg.PasswordResetRateWindow, h.cfg.PasswordResetRateLimit
	}
	var attempts int
	err := h.db.QueryRow(ctx, `INSERT INTO auth_login_rate_buckets(scope,fingerprint,window_started_at,attempts) VALUES($1,$2,now(),1) ON CONFLICT(scope,fingerprint) DO UPDATE SET attempts=CASE WHEN auth_login_rate_buckets.window_started_at < now()-$3::interval THEN 1 ELSE auth_login_rate_buckets.attempts+1 END,window_started_at=CASE WHEN auth_login_rate_buckets.window_started_at < now()-$3::interval THEN now() ELSE auth_login_rate_buckets.window_started_at END RETURNING attempts`, scope, fingerprint, window.String()).Scan(&attempts)
	return attempts <= limit, err
}

type networkMeta struct{ asn, name, domain, countryCode, countryName any }

func (h *loginHandler) lookupNetwork(ctx context.Context, ip net.IP) networkMeta {
	var out networkMeta
	if h.cfg.IPInfoToken == "" || ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsMulticast() {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	url := "https://api.ipinfo.io/lite/" + ip.String() + "?token=" + url.QueryEscape(h.cfg.IPInfoToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return out
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return out
	}
	var result struct {
		IP          string `json:"ip"`
		ASN         string `json:"asn"`
		ASName      string `json:"as_name"`
		ASDomain    string `json:"as_domain"`
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&result) != nil || result.IP != ip.String() {
		return out
	}
	if result.ASN != "" {
		out.asn = result.ASN
	}
	if result.ASName != "" {
		out.name = result.ASName
	}
	if result.ASDomain != "" {
		out.domain = result.ASDomain
	}
	if result.CountryCode != "" {
		out.countryCode = result.CountryCode
	}
	if result.Country != "" {
		out.countryName = result.Country
	}
	return out
}

func (h *loginHandler) recordAttempt(ctx context.Context, userID any, identifier string, success bool, reason string, ip net.IP, ua string) error {
	meta := h.lookupNetwork(ctx, ip)
	var tx pgx.Tx
	var err error
	tx, err = h.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var username string
	if s, ok := userID.(string); ok {
		_ = h.db.QueryRow(ctx, `SELECT username FROM auth_users WHERE id=$1`, s).Scan(&username)
	} else if userID == nil && identifier != "" {
		var discoveredID string
		if err := h.db.QueryRow(ctx, `SELECT id::text,username FROM auth_users WHERE national_id_number=$1`, strings.TrimSpace(identifier)).Scan(&discoveredID, &username); err == nil {
			userID = discoveredID
		}
	}
	if err = insertAttempt(ctx, tx, userID, username, identifier, success, reason, ip, ua, meta); err == nil {
		err = tx.Commit(ctx)
	}
	return err
}

func insertAttempt(ctx context.Context, tx pgx.Tx, userID any, username, identifier string, success bool, reason string, ip net.IP, ua string, m networkMeta) error {
	var ipValue any
	if ip != nil {
		ipValue = ip.String()
	}
	if len(identifier) > 254 {
		identifier = identifier[:254]
	}
	if len(username) > 32 {
		username = username[:32]
	}
	if len(ua) > 512 {
		ua = ua[:512]
	}
	_, err := tx.Exec(ctx, `INSERT INTO auth_login_attempts(user_id,username_snapshot,attempted_identifier,succeeded,failure_reason,remote_ip,user_agent,network_asn,network_name,network_domain,country_code,country_name) VALUES($1,$2,$3,$4,NULLIF($5,''),$6,$7,$8,$9,$10,$11,$12)`, userID, nullString(username), identifier, success, reason, ipValue, nullString(ua), m.asn, m.name, m.domain, m.countryCode, m.countryName)
	return err
}
func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (h *loginHandler) currentSession(c fiber.Ctx) error {
	claims := auth.CurrentClaims(c)
	var user struct {
		ID        string `json:"id"`
		Username  string `json:"username"`
		Email     string `json:"email"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
		Role      string `json:"role"`
	}
	err := h.db.QueryRow(c.Context(), `SELECT id::text,username,email,first_name,last_name,role_name FROM auth_users WHERE id=$1`, claims.Subject).Scan(&user.ID, &user.Username, &user.Email, &user.FirstName, &user.LastName, &user.Role)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	roles, err := h.accountRoles(c.Context(), claims.Subject)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	user.Role = claims.Role
	return c.JSON(fiber.Map{"data": fiber.Map{"user": user, "role": claims.Role, "roles": roles, "redirect_path": redirectForRole(claims.Role)}})
}
func (h *loginHandler) logout(c fiber.Ctx) error {
	claims := auth.CurrentClaims(c)
	_, err := h.db.Exec(c.Context(), `UPDATE auth_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, claims.ID)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	c.Cookie(&fiber.Cookie{Name: h.cfg.SessionCookieName, Value: "", Path: "/", HTTPOnly: true, Secure: h.cfg.Environment == "production", SameSite: "Strict", MaxAge: -1, Expires: time.Unix(1, 0)})
	return c.JSON(fiber.Map{"data": fiber.Map{"success": true}})
}

type attemptRow struct {
	ID            int64     `json:"id"`
	Username      *string   `json:"username"`
	Identifier    string    `json:"identifier"`
	Succeeded     bool      `json:"succeeded"`
	FailureReason *string   `json:"failure_reason"`
	OccurredAt    time.Time `json:"occurred_at"`
	RemoteIP      *string   `json:"ip"`
	ASN           *string   `json:"asn"`
	Network       *string   `json:"network"`
	Domain        *string   `json:"domain"`
	CountryCode   *string   `json:"country_code"`
	Country       *string   `json:"country"`
	UserAgent     *string   `json:"user_agent"`
}

func (h *loginHandler) myAttempts(c fiber.Ctx) error  { return h.listAttempts(c, false) }
func (h *loginHandler) allAttempts(c fiber.Ctx) error { return h.listAttempts(c, true) }
func (h *loginHandler) listAttempts(c fiber.Ctx, all bool) error {
	limit := queryInt(c.Query("limit"), 20)
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	offset := queryInt(c.Query("offset"), 0)
	if offset < 0 {
		offset = 0
	}
	claims := auth.CurrentClaims(c)
	query := `SELECT id,username_snapshot,attempted_identifier,succeeded,failure_reason,occurred_at,host(remote_ip),network_asn,network_name,network_domain,country_code,country_name,user_agent FROM auth_login_attempts WHERE user_id=$1 ORDER BY occurred_at DESC,id DESC LIMIT $2 OFFSET $3`
	args := []any{claims.Subject, limit, offset}
	if all {
		query = `SELECT id,username_snapshot,attempted_identifier,succeeded,failure_reason,occurred_at,host(remote_ip),network_asn,network_name,network_domain,country_code,country_name,user_agent FROM auth_login_attempts ORDER BY occurred_at DESC,id DESC LIMIT $1 OFFSET $2`
		args = []any{limit, offset}
	}
	rows, err := h.db.Query(c.Context(), query, args...)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer rows.Close()
	out := make([]attemptRow, 0, limit)
	for rows.Next() {
		var item attemptRow
		if err := rows.Scan(&item.ID, &item.Username, &item.Identifier, &item.Succeeded, &item.FailureReason, &item.OccurredAt, &item.RemoteIP, &item.ASN, &item.Network, &item.Domain, &item.CountryCode, &item.Country, &item.UserAgent); err != nil {
			return fiber.ErrServiceUnavailable
		}
		out = append(out, item)
	}
	if rows.Err() != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": out, "pagination": fiber.Map{"limit": limit, "offset": offset}})
}

func queryInt(value string, fallback int) int {
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}
