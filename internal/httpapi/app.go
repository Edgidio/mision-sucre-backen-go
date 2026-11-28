package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/helmet"
	"github.com/gofiber/fiber/v3/middleware/limiter"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"github.com/jackc/pgx/v5/pgxpool"
	"mision-sucre/server/internal/auth"
	"mision-sucre/server/internal/config"
)

type Database interface{ Ping(context.Context) error }

func New(cfg config.Config, db Database, log *slog.Logger) (*fiber.App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	key, err := cfg.SigningKey()
	if err != nil {
		return nil, err
	}
	tokens := auth.NewTokens(key, cfg.JWTIssuer, cfg.JWTAudience, cfg.JWTTTL)
	app := fiber.New(fiber.Config{
		AppName: "Misión Sucre API", Immutable: true,
		BodyLimit: cfg.BodyLimit, ReadTimeout: cfg.ReadTimeout, WriteTimeout: cfg.WriteTimeout, IdleTimeout: cfg.IdleTimeout,
		StructValidator: newValidator(), ErrorHandler: errorHandler(log),
		TrustProxy: len(cfg.TrustedProxies) > 0, TrustProxyConfig: fiber.TrustProxyConfig{Proxies: cfg.TrustedProxies},
		ProxyHeader: fiber.HeaderXForwardedFor, EnableIPValidation: true,
	})
	app.Use(requestid.New())
	app.Use(recover.New())
	app.Use(helmet.New())
	app.Use(cors.New(cors.Config{
		AllowOrigins: cfg.Origins, AllowMethods: []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowHeaders: []string{"Content-Type", "Authorization"}, ExposeHeaders: []string{"X-Request-ID"},
		AllowCredentials: true,
	}))
	app.Use(func(c fiber.Ctx) error {
		if c.Method() == fiber.MethodGet || c.Method() == fiber.MethodHead || c.Method() == fiber.MethodOptions {
			return c.Next()
		}
		origin := c.Get(fiber.HeaderOrigin)
		if origin == "" {
			return c.Next()
		}
		for _, allowed := range cfg.Origins {
			if origin == allowed {
				return c.Next()
			}
		}
		return fiber.ErrForbidden
	})
	app.Use(func(c fiber.Ctx) error {
		c.Set(fiber.HeaderCacheControl, "no-store")
		return c.Next()
	})
	app.Get("/api/v1/health/live", func(c fiber.Ctx) error { return c.JSON(fiber.Map{"status": "ok"}) })
	app.Get("/api/v1/health/ready", func(c fiber.Ctx) error {
		ctx, cancel := context.WithTimeout(c.Context(), cfg.DBTimeout)
		defer cancel()
		if db == nil || db.Ping(ctx) != nil {
			return fiber.ErrServiceUnavailable
		}
		return c.JSON(fiber.Map{"status": "ready"})
	})
	app.Use(limiter.New(limiter.Config{
		Max: cfg.RateLimitMax, Expiration: cfg.RateLimitWindow,
		LimitReached: func(c fiber.Ctx) error { return fiber.ErrTooManyRequests },
	}))
	pool, ok := db.(*pgxpool.Pool)
	var admissionsHandler *loginHandler
	if ok {
		h := &loginHandler{cfg: cfg, db: pool, tokens: tokens, key: key, client: &http.Client{Timeout: 3 * time.Second}}
		h.register(app)
		admissionsHandler = h
	}
	admin := app.Group("/api/v1/admin")
	if ok {
		admin.Use(tokens.RequireSession(pool, cfg.SessionCookieName))
	} else {
		admin.Use(tokens.RequireAuth)
	}
	admin.Use(auth.RequireAnyRole("admin", "super_admin"))
	if admissionsHandler != nil {
		admin.Get("/admissions", admissionsHandler.listAdmissions)
	}
	admin.Get("/session", func(c fiber.Ctx) error {
		claims := auth.CurrentClaims(c)
		return c.JSON(fiber.Map{"data": fiber.Map{"user_id": claims.Subject, "role": claims.Role}})
	})
	return app, nil
}

func errorHandler(log *slog.Logger) fiber.ErrorHandler {
	return func(c fiber.Ctx, err error) error {
		status, message := http.StatusInternalServerError, "Ocurrió un error interno."
		fields := map[string]string{}
		var validationErrors validator.ValidationErrors
		var syntaxError *json.SyntaxError
		var typeError *json.UnmarshalTypeError
		var fiberError *fiber.Error
		switch {
		case errors.As(err, &syntaxError), errors.As(err, &typeError), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			status, message = http.StatusBadRequest, "El cuerpo JSON de la solicitud es inválido."
		case errors.As(err, &validationErrors):
			status, message = http.StatusUnprocessableEntity, "Revisa los campos indicados."
			for _, field := range validationErrors {
				fields[field.Field()] = "El valor no cumple la regla: " + field.Tag()
			}
		case errors.As(err, &fiberError):
			status = fiberError.Code
			messages := map[int]string{
				400: "Solicitud inválida.", 401: "Debes iniciar sesión.", 403: "No tienes permiso para esta acción.",
				404: "Ruta no encontrada.", 405: "Método no permitido.", 413: "La solicitud supera el tamaño permitido.",
				409: "El registro entra en conflicto con una cuenta existente.", 429: "Demasiadas solicitudes. Intenta nuevamente más tarde.", 503: "Servicio temporalmente no disponible.",
			}
			if text, ok := messages[status]; ok {
				message = text
			} else if status < 500 {
				message = "No se pudo procesar la solicitud."
			}
		}
		id := requestid.FromContext(c)
		if status >= 500 {
			// Do not log raw SQL errors, request bodies, tokens, or database credentials.
			log.Error("request_failed", "request_id", id, "status", status, "at", time.Now().UTC())
		}
		return c.Status(status).JSON(fiber.Map{"error": fiber.Map{"message": message, "fields": fields, "request_id": id}})
	}
}
