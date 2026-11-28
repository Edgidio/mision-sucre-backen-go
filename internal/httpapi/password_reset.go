package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"mision-sucre/server/internal/auth"
)

//go:embed templates/password_reset.html
var passwordResetHTML string
var passwordResetTemplate = template.Must(template.New("password-reset").Parse(passwordResetHTML))

func (h *loginHandler) sendPasswordReset(ctx context.Context, email string) (bool, error) {
	if h.cfg.ResendAPIKey == "" {
		return false, errors.New("email unavailable")
	}
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var id, name string
	// Pending verification and disabled accounts cannot use recovery to activate themselves.
	err = tx.QueryRow(ctx, `SELECT id::text,first_name FROM auth_users WHERE email=$1 AND active FOR UPDATE`, email).Scan(&id, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var cooling bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM auth_password_resets WHERE user_id=$1 AND last_sent_at>now()-$2::interval)`, id, h.cfg.PasswordResetCooldown.String()).Scan(&cooling); err != nil {
		return false, err
	}
	if cooling {
		return false, nil
	}
	raw, hash, err := verificationToken()
	if err != nil {
		return false, err
	}
	link := h.cfg.PublicURL + "/restablecer-contrasena#token=" + raw
	minutes := int(h.cfg.PasswordResetTTL.Minutes())
	var body bytes.Buffer
	if err = passwordResetTemplate.Execute(&body, struct {
		Name, Link string
		Minutes    int
	}{name, link, minutes}); err != nil {
		return false, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO auth_password_resets(user_id,token_hash,expires_at,last_sent_at) VALUES($1,$2,now()+$3::interval,now()) ON CONFLICT(user_id) DO UPDATE SET token_hash=excluded.token_hash,expires_at=excluded.expires_at,last_sent_at=excluded.last_sent_at`, id, hash, h.cfg.PasswordResetTTL.String()); err != nil {
		return false, err
	}
	payload, _ := json.Marshal(map[string]any{"from": h.cfg.MailFrom, "to": []string{email}, "subject": "Recupera tu acceso · Misión Sucre El Espinal", "html": body.String(), "text": fmt.Sprintf("Hola, %s. Crea una nueva contraseña para tu cuenta de Misión Sucre El Espinal: %s\nEl enlace vence en %d minutos y solo se puede usar una vez. Si no lo solicitaste, ignora este mensaje: tu contraseña no ha cambiado.", name, link, minutes)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.resend.com/emails", bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+h.cfg.ResendAPIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", fmt.Sprintf("password-reset-%x", hash))
	resp, err := h.client.Do(req)
	if err != nil {
		return false, errors.New("email transport unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, errors.New("email provider rejected request")
	}
	// Rollback on delivery failure keeps the previous link usable.
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (h *loginHandler) forgotPassword(c fiber.Ctx) error {
	var in struct {
		NationalID string `json:"national_id"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	in.NationalID = strings.TrimSpace(in.NationalID)
	if len(in.NationalID) < 5 || len(in.NationalID) > 9 || strings.Trim(in.NationalID, "0123456789") != "" {
		return admissionValidation(c, "national_id", "Escribe tu cédula con 5 a 9 números, sin puntos ni letras.")
	}
	if h.cfg.ResendAPIKey == "" {
		return fiber.ErrServiceUnavailable
	}
	// Keep delivery timing independent of account lookup. Only a masked destination
	// is returned; neither the full email nor a token leaves the server in this response.
	timer := time.NewTimer(h.cfg.PasswordResetResponseDelay)
	defer timer.Stop()
	ctx, cancel := context.WithTimeout(c.Context(), h.cfg.PasswordResetResponseDelay-time.Second)
	defer cancel()
	for _, item := range []struct{ scope, value string }{{"password_reset_ip", c.IP()}, {"password_reset_email", in.NationalID}} {
		allowed, err := h.consumeRate(ctx, item.scope, item.value)
		if err != nil {
			return fiber.ErrServiceUnavailable
		}
		if !allowed {
			return fiber.ErrTooManyRequests
		}
	}
	var email string
	err := h.db.QueryRow(ctx, `SELECT email FROM auth_users WHERE national_id_number=$1 AND active`, in.NationalID).Scan(&email)
	masked := ""
	message := "Si la cédula corresponde a una cuenta activa, recibirás un enlace en su correo registrado. Revisa también la carpeta de spam."
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fiber.ErrServiceUnavailable
	}
	if email != "" {
		sent, sendErr := h.sendPasswordReset(ctx, email)
		if sendErr != nil {
			slog.Error("password_reset_delivery_failed")
			<-timer.C
			return c.Status(503).JSON(fiber.Map{"error": fiber.Map{"message": "No pudimos enviar el enlace. Inténtalo nuevamente en unos minutos."}})
		}
		masked = maskRecoveryEmail(email)
		message = "Ya solicitaste un enlace hace poco. Revisa tu correo o espera para pedir otro."
		if sent {
			message = "Enviamos un enlace a tu correo electrónico para crear una nueva contraseña."
		}
	}
	<-timer.C
	return c.JSON(fiber.Map{"data": fiber.Map{"message": message, "masked_email": masked, "expires_in_minutes": int(h.cfg.PasswordResetTTL.Minutes()), "retry_after_seconds": int(h.cfg.PasswordResetCooldown.Seconds())}})
}

func maskRecoveryEmail(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 {
		return "***@***"
	}
	local := []rune(parts[0])
	visible := min(4, max(0, len(local)-1))
	domain := strings.Split(parts[1], ".")
	prefix := ""
	if len(domain[0]) > 1 {
		prefix = string([]rune(domain[0])[0])
	}
	suffix := ""
	if len(domain) > 1 {
		suffix = "." + domain[len(domain)-1]
	}
	return string(local[:visible]) + "***@" + prefix + "***" + suffix
}

func invalidPasswordReset(c fiber.Ctx) error {
	return c.Status(422).JSON(fiber.Map{"error": fiber.Map{"code": "invalid_reset_token", "message": "El enlace venció, ya se utilizó o fue reemplazado. Solicita uno nuevo para recuperar tu acceso."}})
}

func (h *loginHandler) resetPassword(c fiber.Ctx) error {
	var in struct {
		Token           string `json:"token"`
		Password        string `json:"password"`
		ConfirmPassword string `json:"confirm_password"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.Context(), 8*time.Second)
	defer cancel()
	allowed, err := h.consumeRate(ctx, "password_reset_confirm", c.IP())
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if !allowed {
		return fiber.ErrTooManyRequests
	}
	b, err := base64.RawURLEncoding.DecodeString(in.Token)
	if err != nil || len(b) != 32 {
		return invalidPasswordReset(c)
	}
	if err := auth.ValidatePassword(in.Password); err != nil {
		return admissionValidation(c, "password", err.Error())
	}
	if in.Password != in.ConfirmPassword {
		return admissionValidation(c, "confirm_password", "Las contraseñas no coinciden.")
	}
	hash := sha256.Sum256([]byte(in.Token))
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	var id string
	err = tx.QueryRow(ctx, `SELECT u.id::text FROM auth_users u JOIN auth_password_resets r ON r.user_id=u.id WHERE r.token_hash=$1 AND u.active FOR UPDATE OF u`, hash[:]).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalidPasswordReset(c)
	}
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	// Revalidate after the user lock; serializes simultaneous resets and resends.
	tag, err := tx.Exec(ctx, `DELETE FROM auth_password_resets WHERE user_id=$1 AND token_hash=$2 AND expires_at>clock_timestamp()`, id, hash[:])
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if tag.RowsAffected() != 1 {
		return invalidPasswordReset(c)
	}
	passwordHash, err := auth.HashPassword(in.Password, h.cfg.BcryptCost)
	if err != nil {
		return fiber.ErrInternalServerError
	}
	if _, err = tx.Exec(ctx, `UPDATE auth_users SET password_hash=$2,updated_at=now() WHERE id=$1`, id, string(passwordHash)); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, id); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": fiber.Map{"message": "Tu contraseña se actualizó con éxito. Ya puedes iniciar sesión con tu cédula y tu nueva contraseña."}})
}
