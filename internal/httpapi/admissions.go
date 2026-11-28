package httpapi

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/pgconn"
	"mision-sucre/server/internal/auth"
)

type admissionRequest struct {
	FirstName             string `json:"nombres"`
	LastName              string `json:"apellidos"`
	NationalID            string `json:"cedula"`
	BirthDate             string `json:"fechaNacimiento"`
	Gender                string `json:"genero"`
	MaritalStatus         string `json:"estadoCivil"`
	Phone                 string `json:"telefono"`
	Email                 string `json:"email"`
	Municipality          string `json:"municipio"`
	Address               string `json:"direccion"`
	Degree                string `json:"tituloObtenido"`
	GraduationYear        int    `json:"añoGraduacion"`
	GraduationInstitution string `json:"institucionEgreso"`
	Program               string `json:"programaInteres"`
	Motivation            string `json:"motivacion"`
	Password              string `json:"password"`
	ConfirmPassword       string `json:"confirm_password"`
}

var (
	studentEmailPattern = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
)

func (h *loginHandler) registerAdmissionRoutes(app *fiber.App) {
	app.Post("/api/v1/admissions", h.createAdmission)
	app.Post("/api/v1/admissions/availability", h.admissionAvailability)
	app.Post("/api/v1/auth/verify-email", h.confirmVerification)
	app.Post("/api/v1/auth/resend-verification", h.resendVerification)
}

type admissionRow struct {
	ID                    string    `json:"id"`
	NationalID            string    `json:"cedula"`
	FirstName             string    `json:"nombres"`
	LastName              string    `json:"apellidos"`
	Email                 string    `json:"email"`
	BirthDate             time.Time `json:"fecha_nacimiento"`
	Gender                string    `json:"genero"`
	MaritalStatus         *string   `json:"estado_civil"`
	Phone                 string    `json:"telefono"`
	Municipality          *string   `json:"municipio"`
	Address               string    `json:"direccion"`
	Degree                string    `json:"titulo_obtenido"`
	GraduationYear        int       `json:"año_graduacion"`
	GraduationInstitution string    `json:"institucion_egreso"`
	Program               string    `json:"programa_interes"`
	Motivation            *string   `json:"motivacion"`
	Status                string    `json:"estado_solicitud"`
	CreatedAt             time.Time `json:"fecha_solicitud"`
	Version               int       `json:"version"`
}

func (h *loginHandler) listAdmissions(c fiber.Ctx) error {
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
	ctx, cancel := context.WithTimeout(c.Context(), 8*time.Second)
	defer cancel()
	var total int64
	search := strings.TrimSpace(c.Query("q"))
	if len(search) > 100 {
		return fiber.ErrBadRequest
	}
	search = strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(search)
	status := c.Query("status")
	if status != "" && !validAdmissionStatus(status) {
		return fiber.ErrBadRequest
	}
	filter := ` FROM student_admission_applications a JOIN auth_users u ON u.id=a.user_id WHERE ($1='' OR a.status=$1) AND ($2='' OR a.national_id ILIKE '%'||$2||'%' OR u.first_name||' '||u.last_name ILIKE '%'||$2||'%' OR u.email ILIKE '%'||$2||'%')`
	if err := h.db.QueryRow(ctx, `SELECT count(*)`+filter, status, search).Scan(&total); err != nil {
		return fiber.ErrServiceUnavailable
	}
	rows, err := h.db.Query(ctx, admissionColumns+filter+` ORDER BY a.created_at DESC,a.id DESC LIMIT $3 OFFSET $4`, status, search, limit, offset)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer rows.Close()
	items := make([]admissionRow, 0, limit)
	for rows.Next() {
		var item admissionRow
		if err := scanAdmission(rows, &item); err != nil {
			return fiber.ErrServiceUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": items, "pagination": fiber.Map{"limit": limit, "offset": offset, "total": total}})
}

func (h *loginHandler) createAdmission(c fiber.Ctx) error {
	var in admissionRequest
	if err := c.Bind().JSON(&in); err != nil {
		return err
	}
	idType, idNumber, idValid := parseNationalID(in.NationalID)
	if !idValid {
		return admissionValidation(c, "cedula", "Escribe una cédula válida, por ejemplo V-12345678.")
	}
	if strings.TrimSpace(in.FirstName) == "" || len(in.FirstName) > 100 {
		return admissionValidation(c, "nombres", "Completa tus nombres (máximo 100 caracteres).")
	}
	if strings.TrimSpace(in.LastName) == "" || len(in.LastName) > 100 {
		return admissionValidation(c, "apellidos", "Completa tus apellidos (máximo 100 caracteres).")
	}
	if in.Gender != "masculino" && in.Gender != "femenino" {
		return admissionValidation(c, "genero", "Selecciona una opción válida.")
	}
	if in.MaritalStatus != "" && in.MaritalStatus != "soltero" && in.MaritalStatus != "casado" && in.MaritalStatus != "divorciado" && in.MaritalStatus != "viudo" {
		return admissionValidation(c, "estadoCivil", "Selecciona una opción válida.")
	}
	if !studentEmailPattern.MatchString(in.Email) || len(in.Email) > 254 {
		return admissionValidation(c, "email", "Escribe un correo electrónico válido.")
	}
	if !validPhone(in.Phone) {
		return admissionValidation(c, "telefono", "Escribe un teléfono válido de entre 10 y 15 dígitos.")
	}
	birthDate, err := time.Parse("2006-01-02", in.BirthDate)
	if err != nil || !birthDate.Before(time.Now()) || birthDate.Year() < 1900 {
		return admissionValidation(c, "fechaNacimiento", "Elige una fecha de nacimiento válida, anterior a hoy.")
	}
	if in.Degree != "bachiller" && in.Degree != "tsu" && in.Degree != "licenciatura" {
		return admissionValidation(c, "tituloObtenido", "Selecciona un título válido.")
	}
	if in.GraduationYear < 1950 || in.GraduationYear > time.Now().Year() || in.GraduationYear < birthDate.Year() {
		return admissionValidation(c, "añoGraduacion", "Revisa el año de graduación y su relación con la fecha de nacimiento.")
	}
	if strings.TrimSpace(in.GraduationInstitution) == "" || len(in.GraduationInstitution) > 160 {
		return admissionValidation(c, "institucionEgreso", "Completa la institución de egreso (máximo 160 caracteres).")
	}
	if in.Program != "administracion" && in.Program != "educacion" && in.Program != "informatica" && in.Program != "enfermeria" && in.Program != "contaduria" {
		return admissionValidation(c, "programaInteres", "Selecciona un programa válido.")
	}
	if len(in.Municipality) > 100 || len(in.Address) > 1000 || len(in.Motivation) > 1000 {
		return admissionValidation(c, "direccion", "Revisa la longitud de la dirección o información adicional.")
	}
	if err := auth.ValidatePassword(in.Password); err != nil {
		return admissionValidation(c, "password", err.Error())
	}
	if in.Password != in.ConfirmPassword {
		return admissionValidation(c, "confirm_password", "Las contraseñas no coinciden.")
	}
	ctx, cancel := context.WithTimeout(c.Context(), 8*time.Second)
	defer cancel()
	ip := c.IP()
	if net.ParseIP(ip) == nil {
		return fiber.ErrBadRequest
	}
	allowed, err := h.consumeRate(ctx, "registration", ip)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if !allowed {
		return c.Status(429).JSON(fiber.Map{"error": fiber.Map{"message": "Se recibieron demasiadas solicitudes desde esta conexión. Espera unos minutos antes de volver a intentarlo."}})
	}
	var duplicate bool
	if err = h.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM auth_users WHERE national_id_number=$1) OR EXISTS(SELECT 1 FROM student_admission_applications WHERE national_id_number=$1)`, idNumber).Scan(&duplicate); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if duplicate {
		return duplicateNationalID(c)
	}
	hash, err := auth.HashPassword(in.Password, h.cfg.BcryptCost)
	if err != nil {
		return fiber.ErrInternalServerError
	}
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	identifier := idType + idNumber
	username := strings.ToLower(identifier)
	email := strings.ToLower(strings.TrimSpace(in.Email))
	var userID string
	err = tx.QueryRow(ctx, `INSERT INTO auth_users(username,email,first_name,last_name,password_hash,role_name,active,national_id_number) VALUES($1,$2,btrim($3),btrim($4),$5,'student',false,$6) RETURNING id::text`, username, email, in.FirstName, in.LastName, string(hash), idNumber).Scan(&userID)
	if err != nil {
		return admissionCreateError(c, err)
	}
	var admissionID string
	err = tx.QueryRow(ctx, `INSERT INTO student_admission_applications(user_id,national_id,national_id_type,national_id_number,birth_date,gender,marital_status,phone,municipality,address,previous_degree,graduation_year,graduation_institution,program_interest,motivation) VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,''),$8,NULLIF($9,''),$10,$11,$12,btrim($13),$14,NULLIF($15,'')) RETURNING id::text`, userID, identifier, idType, idNumber, birthDate, in.Gender, in.MaritalStatus, in.Phone, in.Municipality, in.Address, in.Degree, in.GraduationYear, in.GraduationInstitution, in.Program, in.Motivation).Scan(&admissionID)
	if err != nil {
		return admissionCreateError(c, err)
	}
	if err = notifyAdmissionStaff(ctx, tx, admissionID, "Nueva solicitud de ingreso", "Una persona completó su registro. Su correo está pendiente de confirmación."); err != nil {
		return fiber.ErrServiceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return fiber.ErrServiceUnavailable
	}
	mailCtx, mailCancel := context.WithTimeout(c.Context(), 5*time.Second)
	defer mailCancel()
	sent, _ := h.sendVerification(mailCtx, email)
	message := "Enviamos un enlace a tu correo electrónico para confirmar tu cuenta."
	if !sent {
		message = "Tu solicitud quedó guardada, pero no pudimos enviar el correo. Solicita un nuevo enlace desde la pantalla de verificación."
	}
	return c.Status(201).JSON(fiber.Map{"data": fiber.Map{"status": "pending_email_verification", "email_sent": sent, "message": message}})
}

func parseNationalID(value string) (string, string, bool) {
	value = strings.ToUpper(strings.TrimSpace(value))
	idType := "V"
	if len(value) > 0 && (value[0] == 'V' || value[0] == 'E') {
		idType = value[:1]
		value = value[1:]
	}
	value = strings.NewReplacer(" ", "", "-", "", ".", "").Replace(value)
	if len(value) < 5 || len(value) > 9 {
		return "", "", false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return "", "", false
		}
	}
	return idType, value, true
}
func validPhone(value string) bool {
	digits := 0
	for _, r := range value {
		if r >= '0' && r <= '9' {
			digits++
		} else if !strings.ContainsRune("+ ()-", r) {
			return false
		}
	}
	return digits >= 10 && digits <= 15
}
func admissionValidation(c fiber.Ctx, field, message string) error {
	return c.Status(422).JSON(fiber.Map{"error": fiber.Map{"message": "Revisa los datos indicados antes de enviar.", "fields": fiber.Map{field: message}}})
}
func duplicateNationalID(c fiber.Ctx) error {
	return c.Status(409).JSON(fiber.Map{"error": fiber.Map{"message": "Esta cédula ya aparece registrada en el sistema. Debes acudir a la aldea para recibir ayuda.", "fields": fiber.Map{"cedula": "Esta cédula ya está registrada. Acude a la aldea."}}})
}
func admissionCreateError(c fiber.Ctx, err error) error {
	var pgerr *pgconn.PgError
	if errors.As(err, &pgerr) && pgerr.Code == "23505" {
		switch pgerr.ConstraintName {
		case "auth_users_national_id_number_key", "student_admission_applications_national_id_key", "student_admission_applications_national_id_number_key", "auth_users_username_unique":
			return duplicateNationalID(c)
		case "auth_users_email_unique":
			return c.Status(409).JSON(fiber.Map{"error": fiber.Map{"message": "Este correo electrónico ya está asociado a una cuenta. Si necesitas ayuda para ingresar, acude a la aldea.", "fields": fiber.Map{"email": "Este correo ya está registrado."}}})
		}
	}
	return fiber.ErrServiceUnavailable
}
