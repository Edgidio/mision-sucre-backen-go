package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/go-playground/validator/v10"
	"github.com/joho/godotenv"
)

type Config struct {
	NotificationPollInterval   time.Duration `env:"NOTIFICATION_POLL_INTERVAL" envDefault:"2s" validate:"min=1000000000,max=30000000000"`
	NotificationMaxConnections int           `env:"NOTIFICATION_MAX_CONNECTIONS" envDefault:"3" validate:"min=1,max=10"`
	PasswordResetTTL           time.Duration `env:"PASSWORD_RESET_TTL" envDefault:"20m" validate:"min=60000000000,max=3600000000000"`
	PasswordResetCooldown      time.Duration `env:"PASSWORD_RESET_COOLDOWN" envDefault:"1m" validate:"min=60000000000"`
	PasswordResetRateLimit     int           `env:"PASSWORD_RESET_RATE_LIMIT_MAX" envDefault:"5" validate:"min=1,max=100"`
	PasswordResetRateWindow    time.Duration `env:"PASSWORD_RESET_RATE_LIMIT_WINDOW" envDefault:"15m" validate:"min=60000000000,max=86400000000000"`
	PasswordResetResponseDelay time.Duration `env:"PASSWORD_RESET_RESPONSE_DELAY" envDefault:"4s" validate:"min=4000000000,max=6000000000"`
	AvailabilityRateLimit      int           `env:"AVAILABILITY_RATE_LIMIT_MAX" envDefault:"30" validate:"min=1,max=100"`
	AvailabilityRateWindow     time.Duration `env:"AVAILABILITY_RATE_LIMIT_WINDOW" envDefault:"5m" validate:"min=60000000000,max=86400000000000"`
	ResendAPIKey               string        `env:"RESEND_API_KEY"`
	MailFrom                   string        `env:"MAIL_FROM"`
	PublicURL                  string        `env:"PUBLIC_APP_URL"`
	VerificationTTL            time.Duration `env:"EMAIL_VERIFICATION_TTL"`
	VerificationCooldown       time.Duration `env:"EMAIL_VERIFICATION_COOLDOWN"`

	Environment         string        `env:"APP_ENV,required" validate:"oneof=development test production"`
	Host                string        `env:"HTTP_HOST,required" validate:"required"`
	Port                int           `env:"HTTP_PORT,required" validate:"min=1,max=65535"`
	ReadTimeout         time.Duration `env:"HTTP_READ_TIMEOUT,required" validate:"gt=0"`
	WriteTimeout        time.Duration `env:"HTTP_WRITE_TIMEOUT,required" validate:"gt=0"`
	IdleTimeout         time.Duration `env:"HTTP_IDLE_TIMEOUT,required" validate:"gt=0"`
	ShutdownTimeout     time.Duration `env:"SHUTDOWN_TIMEOUT,required" validate:"gt=0"`
	BodyLimit           int           `env:"BODY_LIMIT_BYTES,required" validate:"min=1024,max=10485760"`
	Origins             []string      `env:"FRONTEND_ORIGINS,required" envSeparator:"," validate:"min=1"`
	RateLimitMax        int           `env:"RATE_LIMIT_MAX,required" validate:"min=1,max=100000"`
	RateLimitWindow     time.Duration `env:"RATE_LIMIT_WINDOW,required" validate:"min=1000000000"`
	DBHost              string        `env:"DB_HOST,required" validate:"required"`
	DBPort              int           `env:"DB_PORT,required" validate:"min=1,max=65535"`
	DBName              string        `env:"DB_NAME,required" validate:"required"`
	DBUser              string        `env:"DB_USER,required" validate:"required"`
	DBPassword          string        `env:"DB_PASSWORD,required" validate:"required"`
	DBSSLMode           string        `env:"DB_SSLMODE,required" validate:"oneof=disable require verify-ca verify-full"`
	DBSSLRootCert       string        `env:"DB_SSLROOTCERT"`
	DBMaxConns          int32         `env:"DB_MAX_CONNS,required" validate:"min=1,max=100"`
	DBTimeout           time.Duration `env:"DB_TIMEOUT,required" validate:"gt=0"`
	JWTSecretBase64     string        `env:"JWT_SECRET_BASE64,required" validate:"required"`
	JWTIssuer           string        `env:"JWT_ISSUER,required" validate:"required"`
	JWTAudience         string        `env:"JWT_AUDIENCE,required" validate:"required"`
	JWTTTL              time.Duration `env:"JWT_TTL,required" validate:"gt=0,max=3600000000000"`
	BcryptCost          int           `env:"BCRYPT_COST,required" validate:"min=10,max=14"`
	BootstrapUsername   string        `env:"SUPER_ADMIN_BOOTSTRAP_USERNAME"`
	BootstrapNationalID string        `env:"SUPER_ADMIN_BOOTSTRAP_NATIONAL_ID"`
	BootstrapEmail      string        `env:"SUPER_ADMIN_BOOTSTRAP_EMAIL"`
	BootstrapPassword   string        `env:"SUPER_ADMIN_BOOTSTRAP_PASSWORD"`
	BootstrapFirstName  string        `env:"SUPER_ADMIN_BOOTSTRAP_FIRST_NAME"`
	BootstrapLastName   string        `env:"SUPER_ADMIN_BOOTSTRAP_LAST_NAME"`
	RecaptchaSecret     string        `env:"RECAPTCHA_SECRET,required" validate:"required"`
	RecaptchaHosts      []string      `env:"RECAPTCHA_HOSTNAMES,required" envSeparator:"," validate:"min=1"`
	IPInfoToken         string        `env:"IPINFO_TOKEN"`
	SessionCookieName   string        `env:"AUTH_COOKIE_NAME,required" validate:"required"`
	LoginRateLimit      int           `env:"LOGIN_RATE_LIMIT_MAX,required" validate:"min=1,max=100"`
	LoginRateWindow     time.Duration `env:"LOGIN_RATE_LIMIT_WINDOW,required" validate:"min=60000000000,max=86400000000000"`
	TrustedProxies      []string      `env:"TRUSTED_PROXIES" envSeparator:","`
}

// Load respects process variables; .env only supplies values that are absent.
func Load() (Config, error) {
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Config{}, errors.New("no se pudo leer .env")
	}
	cfg, err := env.ParseAs[Config]()
	if err != nil {
		// Parser errors can include raw values. Never expose configuration secrets.
		return Config{}, errors.New("configuración incompleta o inválida; revisa server/.env.example")
	}
	return cfg, cfg.Validate()
}

func (c Config) Validate() error {
	if err := validator.New(validator.WithRequiredStructEnabled()).Struct(c); err != nil {
		return errors.New("configuración fuera de rango; revisa server/.env.example")
	}
	if c.ResendAPIKey != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
			return errors.New("PUBLIC_APP_URL debe ser un origen válido sin rutas")
		}
		if c.Environment == "production" && u.Scheme != "https" {
			return errors.New("PUBLIC_APP_URL debe usar HTTPS en producción")
		}
		if _, err := mail.ParseAddress(c.MailFrom); err != nil || strings.ContainsAny(c.MailFrom, "\r\n") {
			return errors.New("MAIL_FROM debe ser un remitente válido")
		}
		if c.VerificationTTL < time.Minute || c.VerificationTTL > time.Hour || c.VerificationCooldown < time.Minute {
			return errors.New("revisa los tiempos EMAIL_VERIFICATION_*")
		}
	}
	key, err := base64.StdEncoding.DecodeString(c.JWTSecretBase64)
	if err != nil || len(key) < 32 {
		return errors.New("JWT_SECRET_BASE64 debe contener al menos 32 bytes aleatorios en base64")
	}
	for _, origin := range c.Origins {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || strings.Contains(origin, "*") {
			return errors.New("FRONTEND_ORIGINS debe contener orígenes exactos, sin rutas ni comodines")
		}
		if c.Environment == "production" && u.Scheme != "https" {
			return errors.New("FRONTEND_ORIGINS debe usar HTTPS en producción")
		}
	}
	if c.Environment == "production" && c.DBSSLMode != "verify-full" {
		return errors.New("DB_SSLMODE debe ser verify-full en producción")
	}
	if c.Environment == "production" && c.RecaptchaSecret == "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe" {
		return errors.New("en producción configura una clave secreta real de reCAPTCHA")
	}
	for _, host := range c.RecaptchaHosts {
		if host == "" || strings.ContainsAny(host, "/:*?#@ \t\r\n") {
			return errors.New("RECAPTCHA_HOSTNAMES debe contener nombres de dominio sin puertos ni rutas")
		}
	}
	if len(c.SessionCookieName) < 4 || len(c.SessionCookieName) > 64 || strings.ContainsAny(c.SessionCookieName, " ;,=\t\r\n") {
		return errors.New("AUTH_COOKIE_NAME no es válido")
	}
	for _, proxy := range c.TrustedProxies {
		if net.ParseIP(proxy) == nil {
			if _, _, err := net.ParseCIDR(proxy); err != nil {
				return errors.New("TRUSTED_PROXIES debe contener IP o rangos CIDR válidos")
			}
		}
	}
	if err := c.ValidateBootstrap(); err != nil {
		return err
	}
	return nil
}

// ValidateBootstrap accepts either a fully configured one-time seed or no seed credentials.
// Empty credentials are only acceptable once the database records the seed as consumed.
func (c Config) ValidateBootstrap() error {
	if c.BootstrapNationalID != "" {
		if len(c.BootstrapNationalID) < 5 || len(c.BootstrapNationalID) > 9 {
			return errors.New("SUPER_ADMIN_BOOTSTRAP_NATIONAL_ID debe tener entre 5 y 9 números")
		}
		for _, r := range c.BootstrapNationalID {
			if r < '0' || r > '9' {
				return errors.New("SUPER_ADMIN_BOOTSTRAP_NATIONAL_ID debe contener solo números")
			}
		}
	}
	values := []string{c.BootstrapUsername, c.BootstrapEmail, c.BootstrapPassword, c.BootstrapFirstName, c.BootstrapLastName}
	count := 0
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			count++
		}
	}
	if count == 0 {
		return nil
	}
	if count != len(values) {
		return errors.New("configura todas las variables SUPER_ADMIN_BOOTSTRAP_* o ninguna")
	}
	if len(c.BootstrapUsername) < 3 || len(c.BootstrapUsername) > 32 {
		return errors.New("SUPER_ADMIN_BOOTSTRAP_USERNAME debe tener entre 3 y 32 caracteres")
	}
	for _, r := range c.BootstrapUsername {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return errors.New("SUPER_ADMIN_BOOTSTRAP_USERNAME solo puede usar letras ASCII, números, punto, guion y guion bajo")
		}
	}
	if err := validator.New().Var(c.BootstrapEmail, "required,email"); err != nil {
		return errors.New("SUPER_ADMIN_BOOTSTRAP_EMAIL debe ser un correo válido")
	}
	if strings.ContainsAny(c.BootstrapEmail, "\r\n\x00") || len(c.BootstrapEmail) > 254 {
		return errors.New("SUPER_ADMIN_BOOTSTRAP_EMAIL no es válido")
	}
	if len(c.BootstrapPassword) < 15 || len(c.BootstrapPassword) > 72 {
		return errors.New("SUPER_ADMIN_BOOTSTRAP_PASSWORD debe contener entre 15 y 72 bytes")
	}
	var upper, lower, digit, symbol bool
	for _, r := range c.BootstrapPassword {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	if !upper || !lower || !digit || !symbol {
		return errors.New("SUPER_ADMIN_BOOTSTRAP_PASSWORD debe combinar mayúsculas, minúsculas, números y símbolos")
	}
	for _, name := range []string{c.BootstrapFirstName, c.BootstrapLastName} {
		if strings.TrimSpace(name) == "" || len(name) > 100 || strings.ContainsAny(name, "\r\n\x00") {
			return errors.New("el nombre y apellido iniciales deben tener entre 1 y 100 caracteres")
		}
	}
	return nil
}

func (c Config) Address() string { return net.JoinHostPort(c.Host, strconv.Itoa(c.Port)) }

func (c Config) DatabaseURL() string {
	u := url.URL{Scheme: "postgres", Host: net.JoinHostPort(c.DBHost, strconv.Itoa(c.DBPort)), Path: "/" + c.DBName, User: url.UserPassword(c.DBUser, c.DBPassword)}
	q := u.Query()
	q.Set("sslmode", c.DBSSLMode)
	if c.DBSSLRootCert != "" {
		q.Set("sslrootcert", c.DBSSLRootCert)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (c Config) SigningKey() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(c.JWTSecretBase64)
	if err != nil || len(key) < 32 {
		return nil, fmt.Errorf("clave de firma inválida")
	}
	return key, nil
}

// ConsumeBootstrap releases plaintext credentials from process memory after PostgreSQL records the seed.
// The local .env copy is retained when explicitly configured there, as requested for local administration.
func (c *Config) ConsumeBootstrap() error {
	keys := []string{"SUPER_ADMIN_BOOTSTRAP_USERNAME", "SUPER_ADMIN_BOOTSTRAP_EMAIL", "SUPER_ADMIN_BOOTSTRAP_PASSWORD", "SUPER_ADMIN_BOOTSTRAP_FIRST_NAME", "SUPER_ADMIN_BOOTSTRAP_LAST_NAME"}
	for _, key := range keys {
		if err := os.Unsetenv(key); err != nil {
			return errors.New("no se pudieron limpiar las credenciales temporales del seed")
		}
	}
	c.BootstrapUsername, c.BootstrapEmail, c.BootstrapPassword, c.BootstrapFirstName, c.BootstrapLastName = "", "", "", "", ""
	return nil
}
