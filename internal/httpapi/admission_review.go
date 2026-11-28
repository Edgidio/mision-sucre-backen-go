package httpapi

import (
	"context"
	"errors"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"mision-sucre/server/internal/auth"
	"strings"
	"time"
)

const admissionColumns = `SELECT a.id::text,a.national_id_type||'-'||a.national_id_number,u.first_name,u.last_name,u.email,a.birth_date,a.gender,a.marital_status,a.phone,a.municipality,a.address,a.previous_degree,a.graduation_year,a.graduation_institution,a.program_interest,a.motivation,a.status,a.created_at,a.version`

func scanAdmission(row pgx.Row, a *admissionRow) error {
	return row.Scan(&a.ID, &a.NationalID, &a.FirstName, &a.LastName, &a.Email, &a.BirthDate, &a.Gender, &a.MaritalStatus, &a.Phone, &a.Municipality, &a.Address, &a.Degree, &a.GraduationYear, &a.GraduationInstitution, &a.Program, &a.Motivation, &a.Status, &a.CreatedAt, &a.Version)
}
func validAdmissionStatus(s string) bool {
	switch s {
	case "pending_email_verification", "submitted", "under_review", "corrections_requested", "accepted", "rejected":
		return true
	}
	return false
}
func admissionTransition(from, to string) bool {
	switch from {
	case "submitted":
		return to == "under_review"
	case "under_review":
		return to == "corrections_requested" || to == "accepted" || to == "rejected"
	case "corrections_requested", "accepted", "rejected":
		return to == "under_review"
	}
	return false
}

type admissionReview struct {
	ID        int64     `json:"id"`
	Actor     string    `json:"actor"`
	Previous  string    `json:"previous_status"`
	Status    string    `json:"status"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

func (h *loginHandler) admissionDetail(c fiber.Ctx) error {
	claims := auth.CurrentClaims(c)
	ctx, cancel := context.WithTimeout(c.Context(), 8*time.Second)
	defer cancel()
	var item admissionRow
	query := admissionColumns + ` FROM student_admission_applications a JOIN auth_users u ON u.id=a.user_id WHERE `
	var key string
	if claims.Role == "student" {
		query += `a.user_id=$1`
		key = claims.Subject
	} else {
		key = c.Params("id")
		if _, err := uuid.Parse(key); err != nil {
			return fiber.ErrNotFound
		}
		query += `a.id=$1`
	}
	err := scanAdmission(h.db.QueryRow(ctx, query, key), &item)
	if errors.Is(err, pgx.ErrNoRows) {
		return fiber.ErrNotFound
	}
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	rows, err := h.db.Query(ctx, `SELECT id,actor_name,previous_status,new_status,note,created_at FROM admission_reviews WHERE admission_id=$1 ORDER BY id DESC`, item.ID)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer rows.Close()
	history := []admissionReview{}
	for rows.Next() {
		var v admissionReview
		if err := rows.Scan(&v.ID, &v.Actor, &v.Previous, &v.Status, &v.Note, &v.CreatedAt); err != nil {
			return fiber.ErrServiceUnavailable
		}
		history = append(history, v)
	}
	if rows.Err() != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": item, "history": history})
}
func (h *loginHandler) reviewAdmission(c fiber.Ctx) error {
	id := c.Params("id")
	if _, err := uuid.Parse(id); err != nil {
		return fiber.ErrNotFound
	}
	var in struct {
		Status  string `json:"status"`
		Note    string `json:"note"`
		Version int    `json:"version"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	in.Note = strings.TrimSpace(in.Note)
	if len(in.Note) > 2000 {
		return admissionValidation(c, "note", "Escribe una observación de hasta 2000 caracteres.")
	}
	ctx, cancel := context.WithTimeout(c.Context(), 8*time.Second)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	var from, userID string
	var version int
	err = tx.QueryRow(ctx, `SELECT status,user_id::text,version FROM student_admission_applications WHERE id=$1 FOR UPDATE`, id).Scan(&from, &userID, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return fiber.ErrNotFound
	}
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if version != in.Version {
		return admissionConflict(c)
	}
	if !admissionTransition(from, in.Status) {
		return admissionValidation(c, "status", "Este cambio no está disponible para el estado actual.")
	}
	if (in.Status == "corrections_requested" || in.Status == "rejected" || from == "accepted" || from == "rejected") && in.Note == "" {
		return admissionValidation(c, "note", "Indica el motivo para que el aspirante sepa cómo continuar.")
	}
	claims := auth.CurrentClaims(c)
	if err = recordAdmissionReview(ctx, tx, id, claims.Subject, from, in.Status, in.Note); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE student_admission_applications SET status=$2,version=version+1,updated_at=now() WHERE id=$1`, id, in.Status); err != nil {
		return fiber.ErrServiceUnavailable
	}
	title := map[string]string{"under_review": "Estamos revisando tu ingreso", "corrections_requested": "Tu solicitud necesita correcciones", "accepted": "Tu solicitud fue aprobada", "rejected": "Hay una decisión sobre tu ingreso"}[in.Status]
	if _, err = tx.Exec(ctx, `INSERT INTO user_notifications(user_id,role_name,kind,title,body,href) VALUES($1,'student','admission_status',$2,'Consulta el estado y las observaciones de coordinación.','/alumno/dashboard/mi-ingreso')`, userID, title); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": fiber.Map{"message": "Revisión guardada. El aspirante recibirá la notificación."}})
}
func admissionConflict(c fiber.Ctx) error {
	return c.Status(409).JSON(fiber.Map{"error": fiber.Map{"message": "La solicitud cambió mientras la revisabas. Actualiza la ficha antes de continuar."}})
}
func recordAdmissionReview(ctx context.Context, tx pgx.Tx, id, actor, from, to, note string) error {
	_, err := tx.Exec(ctx, `INSERT INTO admission_reviews(admission_id,actor_id,actor_name,previous_status,new_status,note) SELECT $1,id,first_name||' '||last_name,$3,$4,$5 FROM auth_users WHERE id=$2`, id, actor, from, to, note)
	return err
}
func notifyAdmissionStaff(ctx context.Context, tx pgx.Tx, id, title, body string) error {
	_, err := tx.Exec(ctx, `INSERT INTO user_notifications(user_id,role_name,kind,title,body,href) SELECT r.user_id,r.role_name,'admission_received',$2,$3,'/admin/dashboard/nuevo-ingreso?solicitud='||$1 FROM auth_user_roles r JOIN auth_users u ON u.id=r.user_id WHERE r.role_name IN ('admin','super_admin') AND u.active`, id, title, body)
	return err
}

func (h *loginHandler) correctAdmission(c fiber.Ctx) error {
	var in struct {
		Version      int    `json:"version"`
		Phone        string `json:"telefono"`
		Municipality string `json:"municipio"`
		Address      string `json:"direccion"`
		Institution  string `json:"institucion_egreso"`
		Year         int    `json:"año_graduacion"`
		Program      string `json:"programa_interes"`
		Degree       string `json:"titulo_obtenido"`
		Motivation   string `json:"motivacion"`
	}
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	if !validPhone(in.Phone) {
		return admissionValidation(c, "telefono", "Escribe un teléfono válido de 10 a 15 dígitos.")
	}
	if strings.TrimSpace(in.Address) == "" || len(in.Address) > 1000 || len(in.Municipality) > 100 || len(in.Motivation) > 1000 {
		return admissionValidation(c, "direccion", "Revisa la dirección (hasta 1000 caracteres) y los datos de contacto.")
	}
	if strings.TrimSpace(in.Institution) == "" || len(in.Institution) > 160 {
		return admissionValidation(c, "institucion_egreso", "Completa la institución de egreso (hasta 160 caracteres).")
	}
	if in.Program != "administracion" && in.Program != "educacion" && in.Program != "informatica" && in.Program != "enfermeria" && in.Program != "contaduria" {
		return admissionValidation(c, "programa_interes", "Selecciona un programa válido.")
	}
	if in.Degree != "bachiller" && in.Degree != "tsu" && in.Degree != "licenciatura" {
		return admissionValidation(c, "titulo_obtenido", "Selecciona un título válido.")
	}
	ctx, cancel := context.WithTimeout(c.Context(), 8*time.Second)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	userID := auth.CurrentClaims(c).Subject
	var id, status string
	var version int
	var birth time.Time
	err = tx.QueryRow(ctx, `SELECT id::text,status,version,birth_date FROM student_admission_applications WHERE user_id=$1 FOR UPDATE`, userID).Scan(&id, &status, &version, &birth)
	if errors.Is(err, pgx.ErrNoRows) {
		return fiber.ErrNotFound
	}
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if status != "corrections_requested" || version != in.Version {
		return admissionConflict(c)
	}
	if in.Year < 1950 || in.Year < birth.Year() || in.Year > time.Now().Year() {
		return admissionValidation(c, "año_graduacion", "Revisa el año de graduación y la fecha de nacimiento.")
	}
	_, err = tx.Exec(ctx, `UPDATE student_admission_applications SET phone=$2,municipality=$3,address=$4,graduation_institution=$5,graduation_year=$6,program_interest=$7,previous_degree=$8,motivation=$9,status='submitted',version=version+1,updated_at=now() WHERE id=$1`, id, in.Phone, in.Municipality, in.Address, in.Institution, in.Year, in.Program, in.Degree, in.Motivation)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = recordAdmissionReview(ctx, tx, id, userID, status, "submitted", "El aspirante actualizó su ficha y la envió de nuevo."); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = notifyAdmissionStaff(ctx, tx, id, "Correcciones recibidas", "Una solicitud está lista para una nueva revisión."); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": fiber.Map{"message": "Tus correcciones fueron enviadas a coordinación."}})
}
