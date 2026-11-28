package httpapi

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"mision-sucre/server/internal/auth"
)

func (h *loginHandler) accountRoles(ctx context.Context, id string) ([]string, error) {
	var roles []string
	err := h.db.QueryRow(ctx, `SELECT COALESCE(array_agg(role_name ORDER BY role_name),'{}') FROM auth_user_roles WHERE user_id=$1`, id).Scan(&roles)
	return roles, err
}

func (h *loginHandler) selectProfile(c fiber.Ctx) error {
	var in struct {
		Role string `json:"role"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	if redirectForRole(in.Role) == "" || in.Role == "choose_profile" {
		return fiber.ErrBadRequest
	}
	claims := auth.CurrentClaims(c)
	ctx, cancel := context.WithTimeout(c.Context(), 5*time.Second)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	// Serialize role selection with membership changes.
	var id string
	err = tx.QueryRow(ctx, `SELECT id::text FROM auth_users WHERE id=$1 AND active FOR UPDATE`, claims.Subject).Scan(&id)
	if err != nil {
		return fiber.ErrUnauthorized
	}
	tag, err := tx.Exec(ctx, `UPDATE auth_sessions SET selected_role=$3 WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>now() AND EXISTS(SELECT 1 FROM auth_user_roles WHERE user_id=$2 AND role_name=$3)`, claims.ID, id, in.Role)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if tag.RowsAffected() != 1 {
		return fiber.ErrForbidden
	}
	if err = tx.Commit(ctx); err != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": fiber.Map{"role": in.Role, "redirect_path": redirectForRole(in.Role)}})
}

type managedAccount struct {
	ID         string   `json:"id"`
	FirstName  string   `json:"first_name"`
	LastName   string   `json:"last_name"`
	NationalID *string  `json:"national_id"`
	Active     bool     `json:"active"`
	Roles      []string `json:"roles"`
}

func (h *loginHandler) listAccounts(c fiber.Ctx) error {
	q := strings.TrimSpace(c.Query("q"))
	if len(q) > 100 {
		return fiber.ErrBadRequest
	}
	offset := queryInt(c.Query("offset"), 0)
	if offset < 0 || offset > 1000000 {
		return fiber.ErrBadRequest
	}
	ctx, cancel := context.WithTimeout(c.Context(), 5*time.Second)
	defer cancel()
	// Search as literal text, not caller-controlled wildcard patterns.
	q = strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q)
	var total int
	if err := h.db.QueryRow(ctx, `SELECT count(*) FROM auth_users WHERE concat_ws(' ',first_name,last_name,national_id_number) ILIKE '%'||$1||'%'`, q).Scan(&total); err != nil {
		return fiber.ErrServiceUnavailable
	}
	rows, err := h.db.Query(ctx, `SELECT u.id::text,u.first_name,u.last_name,u.national_id_number,u.active,ARRAY(SELECT role_name FROM auth_user_roles WHERE user_id=u.id ORDER BY role_name) FROM auth_users u WHERE concat_ws(' ',u.first_name,u.last_name,u.national_id_number) ILIKE '%'||$1||'%' ORDER BY u.created_at DESC,u.id LIMIT 20 OFFSET $2`, q, offset)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer rows.Close()
	items := make([]managedAccount, 0)
	for rows.Next() {
		var item managedAccount
		if err = rows.Scan(&item.ID, &item.FirstName, &item.LastName, &item.NationalID, &item.Active, &item.Roles); err != nil {
			return fiber.ErrServiceUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": items, "total": total})
}

func (h *loginHandler) updateAccountRoles(c fiber.Ctx) error {
	id := c.Params("id")
	if _, err := uuid.Parse(id); err != nil {
		return fiber.ErrBadRequest
	}
	var in struct {
		Roles []string `json:"roles"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	if len(in.Roles) > 2 {
		return fiber.ErrBadRequest
	}
	seen := map[string]bool{}
	for _, r := range in.Roles {
		if (r != "student" && r != "professor") || seen[r] {
			return fiber.ErrBadRequest
		}
		seen[r] = true
	}
	ctx, cancel := context.WithTimeout(c.Context(), 5*time.Second)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	var exists string
	if err = tx.QueryRow(ctx, `SELECT id::text FROM auth_users WHERE id=$1 FOR UPDATE`, id).Scan(&exists); errors.Is(err, pgx.ErrNoRows) {
		return fiber.ErrNotFound
	} else if err != nil {
		return fiber.ErrServiceUnavailable
	}
	var before []string
	if err = tx.QueryRow(ctx, `SELECT ARRAY(SELECT role_name FROM auth_user_roles WHERE user_id=$1 ORDER BY role_name)`, id).Scan(&before); err != nil {
		return fiber.ErrServiceUnavailable
	}
	protected := false
	for _, r := range before {
		if r == "super_admin" || r == "admin" {
			protected = true
		}
	}
	if len(in.Roles) == 0 && !protected {
		return c.Status(422).JSON(fiber.Map{"error": fiber.Map{"message": "La cuenta debe conservar al menos un perfil."}})
	}
	if _, err = tx.Exec(ctx, `DELETE FROM auth_user_roles WHERE user_id=$1 AND role_name IN ('student','professor')`, id); err != nil {
		return fiber.ErrServiceUnavailable
	}
	for _, r := range in.Roles {
		if _, err = tx.Exec(ctx, `INSERT INTO auth_user_roles(user_id,role_name) VALUES($1,$2)`, id, r); err != nil {
			return fiber.ErrServiceUnavailable
		}
	}
	var after []string
	if err = tx.QueryRow(ctx, `SELECT ARRAY(SELECT role_name FROM auth_user_roles WHERE user_id=$1 ORDER BY role_name)`, id).Scan(&after); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO auth_role_changes(actor_id,user_id,previous_roles,new_roles) VALUES($1,$2,$3,$4)`, auth.CurrentClaims(c).Subject, id, before, after); err != nil {
		return fiber.ErrServiceUnavailable
	}
	// A removed profile stops granting access on the next request; other profiles remain usable.
	if _, err = tx.Exec(ctx, `UPDATE auth_sessions SET selected_role=NULL WHERE user_id=$1 AND selected_role IS NOT NULL AND NOT EXISTS(SELECT 1 FROM auth_user_roles r WHERE r.user_id=$1 AND r.role_name=auth_sessions.selected_role)`, id); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": fiber.Map{"roles": after, "message": "Perfiles actualizados. La persona conserva su cuenta y contraseña."}})
}

func (h *loginHandler) setAccountNationalID(c fiber.Ctx) error {
	id := c.Params("id")
	if _, err := uuid.Parse(id); err != nil {
		return fiber.ErrBadRequest
	}
	var in struct {
		NationalID string `json:"national_id"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	_, number, valid := parseNationalID(in.NationalID)
	if !valid {
		return admissionValidation(c, "national_id", "Escribe una cédula válida.")
	}
	ctx, cancel := context.WithTimeout(c.Context(), 5*time.Second)
	defer cancel()
	// Only complete missing IDs. Existing identities require a separate correction workflow.
	tag, err := h.db.Exec(ctx, `UPDATE auth_users SET national_id_number=$2,updated_at=now() WHERE id=$1 AND national_id_number IS NULL AND NOT EXISTS(SELECT 1 FROM student_admission_applications a WHERE a.national_id_number=$2 AND a.user_id<>$1)`, id, number)
	if err != nil {
		return admissionCreateError(c, err)
	}
	if tag.RowsAffected() != 1 {
		return c.Status(409).JSON(fiber.Map{"error": fiber.Map{"message": "No se pudo asignar la cédula: la cuenta ya tiene una o pertenece a otra persona registrada."}})
	}
	return c.JSON(fiber.Map{"data": fiber.Map{"message": "Cédula guardada. Desde ahora esta cuenta inicia sesión con ese número."}})
}

func (h *loginHandler) admissionAvailability(c fiber.Ctx) error {
	var in struct {
		Field string `json:"field"`
		Value string `json:"value"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	value := strings.ToLower(strings.TrimSpace(in.Value))
	if in.Field == "cedula" {
		_, number, valid := parseNationalID(value)
		if !valid {
			return admissionValidation(c, "cedula", "Escribe una cédula válida.")
		}
		value = number
	} else if in.Field != "email" || len(value) > 254 || !studentEmailPattern.MatchString(value) {
		return fiber.ErrBadRequest
	}
	ctx, cancel := context.WithTimeout(c.Context(), 5*time.Second)
	defer cancel()
	allowed, err := h.consumeRate(ctx, "availability", c.IP())
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if !allowed {
		return fiber.ErrTooManyRequests
	}
	var taken bool
	query := `SELECT EXISTS(SELECT 1 FROM auth_users WHERE email=$1)`
	if in.Field == "cedula" {
		query = `SELECT EXISTS(SELECT 1 FROM auth_users WHERE national_id_number=$1) OR EXISTS(SELECT 1 FROM student_admission_applications WHERE national_id_number=$1)`
	}
	if err = h.db.QueryRow(ctx, query, value).Scan(&taken); err != nil {
		return fiber.ErrServiceUnavailable
	}
	// Only disclose availability requested by the form, never names, status or roles.
	return c.JSON(fiber.Map{"data": fiber.Map{"available": !taken}})
}
