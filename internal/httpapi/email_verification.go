package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
)

//go:embed templates/verification.html
var verificationHTML string
var verificationTemplate = template.Must(template.New("verification").Parse(verificationHTML))

func verificationToken() (string, []byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	raw := base64.RawURLEncoding.EncodeToString(b)
	hash := sha256.Sum256([]byte(raw))
	return raw, hash[:], nil
}

// A user-row lock serializes resend and confirmation. Failed delivery rolls back
// token replacement, preserving any previously valid link. Tokens are never logged.
func (h *loginHandler) sendVerification(ctx context.Context, email string) (bool, error) {
	if h.cfg.ResendAPIKey == "" {
		return false, errors.New("email unavailable")
	}
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var id, name string
	err = tx.QueryRow(ctx, `SELECT u.id::text,u.first_name FROM auth_users u JOIN student_admission_applications a ON a.user_id=u.id WHERE u.email=$1 AND u.role_name='student' AND u.email_verified_at IS NULL AND NOT u.active AND a.status='pending_email_verification' FOR UPDATE OF u`, email).Scan(&id, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var cooling bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM auth_email_verifications WHERE user_id=$1 AND last_sent_at>now()-$2::interval)`, id, h.cfg.VerificationCooldown.String()).Scan(&cooling)
	if err != nil {
		return false, err
	}
	if cooling {
		return false, nil
	}
	raw, hash, err := verificationToken()
	if err != nil {
		return false, err
	}
	link := h.cfg.PublicURL + "/verificar-correo#token=" + raw
	var body bytes.Buffer
	minutes := int(h.cfg.VerificationTTL.Minutes())
	if err = verificationTemplate.Execute(&body, struct {
		Name, Link string
		Minutes    int
	}{name, link, minutes}); err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO auth_email_verifications(user_id,token_hash,expires_at,last_sent_at) VALUES($1,$2,now()+$3::interval,now()) ON CONFLICT(user_id) DO UPDATE SET token_hash=excluded.token_hash,expires_at=excluded.expires_at,last_sent_at=excluded.last_sent_at`, id, hash, h.cfg.VerificationTTL.String())
	if err != nil {
		return false, err
	}
	payload, _ := json.Marshal(map[string]any{"from": h.cfg.MailFrom, "to": []string{email}, "subject": "Confirma tu correo · Misión Sucre El Espinal", "html": body.String(), "text": fmt.Sprintf("Hola, %s. Confirma tu correo para activar tu cuenta de Misión Sucre El Espinal: %s\nEl enlace vence en %d minutos y solo puede usarse una vez. La aprobación del ingreso corresponde a la coordinación. Si no realizaste esta solicitud, ignora este correo.", name, link, minutes)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.resend.com/emails", bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+h.cfg.ResendAPIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", fmt.Sprintf("verify-%x", hash))
	resp, err := h.client.Do(req)
	if err != nil {
		return false, errors.New("email transport unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, errors.New("email provider rejected request")
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (h *loginHandler) resendVerification(c fiber.Ctx) error {
	var in struct {
		Email string `json:"email"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if len(in.Email) > 254 || !studentEmailPattern.MatchString(in.Email) {
		return admissionValidation(c, "email", "Escribe un correo electrónico válido.")
	}
	ctx, cancel := context.WithTimeout(c.Context(), 8*time.Second)
	defer cancel()
	for _, item := range []struct{ scope, value string }{{"verification_ip", c.IP()}, {"verification_email", in.Email}} {
		allowed, err := h.consumeRate(ctx, item.scope, item.value)
		if err != nil {
			return fiber.ErrServiceUnavailable
		}
		if !allowed {
			return fiber.ErrTooManyRequests
		}
	}
	if _, err := h.sendVerification(ctx, in.Email); err != nil {
		return c.Status(503).JSON(fiber.Map{"error": fiber.Map{"message": "No pudimos enviar el correo en este momento. Tu solicitud sigue guardada; vuelve a intentarlo más tarde."}})
	}
	return c.JSON(fiber.Map{"data": fiber.Map{"message": "Si el correo corresponde a una cuenta pendiente y ya pasó el tiempo de espera, recibirás un enlace nuevo. Revisa también la carpeta de spam.", "retry_after_seconds": int(h.cfg.VerificationCooldown.Seconds())}})
}

func invalidVerification(c fiber.Ctx) error {
	return c.Status(422).JSON(fiber.Map{"error": fiber.Map{"message": "El enlace venció, ya se utilizó o fue reemplazado. Si aún no confirmaste tu correo, solicita uno nuevo."}})
}
func (h *loginHandler) confirmVerification(c fiber.Ctx) error {
	var in struct {
		Token string `json:"token"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	b, err := base64.RawURLEncoding.DecodeString(in.Token)
	if err != nil || len(b) != 32 {
		return invalidVerification(c)
	}
	ctx, cancel := context.WithTimeout(c.Context(), 8*time.Second)
	defer cancel()
	allowed, err := h.consumeRate(ctx, "verification_confirm", c.IP())
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if !allowed {
		return fiber.ErrTooManyRequests
	}
	hash := sha256.Sum256([]byte(in.Token))
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	var id string
	err = tx.QueryRow(ctx, `SELECT u.id::text FROM auth_users u JOIN auth_email_verifications v ON v.user_id=u.id JOIN student_admission_applications a ON a.user_id=u.id WHERE v.token_hash=$1 AND u.email_verified_at IS NULL AND NOT u.active AND u.role_name='student' AND a.status='pending_email_verification' FOR UPDATE OF u`, hash[:]).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalidVerification(c)
	}
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	// Re-check after acquiring the user lock: a concurrent resend may have replaced this token.
	tag, err := tx.Exec(ctx, `DELETE FROM auth_email_verifications WHERE user_id=$1 AND token_hash=$2 AND expires_at>clock_timestamp()`, id, hash[:])
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if tag.RowsAffected() != 1 {
		return invalidVerification(c)
	}
	if _, err = tx.Exec(ctx, `UPDATE auth_users SET email_verified_at=now(),active=true,updated_at=now() WHERE id=$1`, id); err != nil {
		return fiber.ErrServiceUnavailable
	}
	var admissionID string
	if err = tx.QueryRow(ctx, `UPDATE student_admission_applications SET status='submitted',version=version+1,updated_at=now() WHERE user_id=$1 AND status='pending_email_verification' RETURNING id::text`, id).Scan(&admissionID); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = notifyAdmissionStaff(ctx, tx, admissionID, "Solicitud lista para revisar", "El aspirante confirmó su correo electrónico."); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": fiber.Map{"message": "Tu correo está confirmado. Ya puedes iniciar sesión; tu solicitud de ingreso queda pendiente de revisión académica."}})
}
