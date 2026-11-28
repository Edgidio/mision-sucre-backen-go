package auth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Claims struct {
	Role string `json:"role"`
	jwt.RegisteredClaims
}

func (t *Tokens) IssueSession(userID, role string) (string, string, error) {
	if userID == "" || role == "" {
		return "", "", errors.New("identidad incompleta")
	}
	sessionID, err := uuid.NewRandom()
	if err != nil {
		return "", "", errors.New("no se pudo crear la sesión")
	}
	now := time.Now()
	claims := Claims{Role: role, RegisteredClaims: jwt.RegisteredClaims{
		Subject: userID, ID: sessionID.String(), Issuer: t.issuer, Audience: jwt.ClaimStrings{t.audience},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(t.ttl)),
	}}
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(t.key)
	if err != nil {
		return "", "", errors.New("no se pudo firmar la sesión")
	}
	return raw, sessionID.String(), nil
}

type Tokens struct {
	key              []byte
	issuer, audience string
	ttl              time.Duration
}

func NewTokens(key []byte, issuer, audience string, ttl time.Duration) *Tokens {
	return &Tokens{key: append([]byte(nil), key...), issuer: issuer, audience: audience, ttl: ttl}
}

// Issue is for the future login service, only after checking credentials and account state.
// No public endpoint issues tokens in this initial foundation.
func (t *Tokens) Issue(userID, role string) (string, error) {
	if userID == "" || role == "" {
		return "", errors.New("identidad incompleta")
	}
	now := time.Now()
	claims := Claims{Role: role, RegisteredClaims: jwt.RegisteredClaims{
		Subject: userID, Issuer: t.issuer, Audience: jwt.ClaimStrings{t.audience},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(t.ttl)),
	}}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(t.key)
}

func (t *Tokens) Verify(raw string) (*Claims, error) {
	claims := new(Claims)
	token, err := jwt.ParseWithClaims(raw, claims, func(_ *jwt.Token) (any, error) { return t.key, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithIssuer(t.issuer),
		jwt.WithAudience(t.audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !token.Valid || claims.Subject == "" || claims.Role == "" {
		return nil, errors.New("token inválido o vencido")
	}
	return claims, nil
}

type claimsKey struct{}

func (t *Tokens) RequireAuth(c fiber.Ctx) error {
	parts := strings.Fields(c.Get(fiber.HeaderAuthorization))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return fiber.ErrUnauthorized
	}
	claims, err := t.Verify(parts[1])
	if err != nil {
		return fiber.ErrUnauthorized
	}
	c.Locals(claimsKey{}, claims)
	return c.Next()
}

// RequireSession checks both the signed token and its unrevoked PostgreSQL session.
// The user's current active status and role are loaded from the database on each protected request.
func (t *Tokens) RequireSession(pool *pgxpool.Pool, cookieName string) fiber.Handler {
	return func(c fiber.Ctx) error {
		raw := ""
		parts := strings.Fields(c.Get(fiber.HeaderAuthorization))
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			raw = parts[1]
		} else {
			raw = c.Cookies(cookieName)
		}
		claims, err := t.Verify(raw)
		if err != nil || claims.ID == "" {
			return fiber.ErrUnauthorized
		}
		ctx, cancel := context.WithTimeout(c.Context(), 5*time.Second)
		defer cancel()
		if err := pool.QueryRow(ctx, `SELECT s.user_id::text,COALESCE(s.selected_role,'choose_profile') FROM auth_sessions s JOIN auth_users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.active AND (s.selected_role IS NULL OR EXISTS(SELECT 1 FROM auth_user_roles r WHERE r.user_id=u.id AND r.role_name=s.selected_role))`, claims.ID, claims.Subject).Scan(&claims.Subject, &claims.Role); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fiber.ErrUnauthorized
			}
			return fiber.ErrServiceUnavailable
		}
		c.Locals(claimsKey{}, claims)
		return c.Next()
	}
}

func RequireRole(role string) fiber.Handler {
	return func(c fiber.Ctx) error {
		claims, ok := c.Locals(claimsKey{}).(*Claims)
		if !ok {
			return fiber.ErrUnauthorized
		}
		if claims.Role != role {
			return fiber.ErrForbidden
		}
		return c.Next()
	}
}

// RequireAnyRole authorizes a route only when a verified token has one of the listed roles.
func RequireAnyRole(roles ...string) fiber.Handler {
	allowed := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		allowed[role] = struct{}{}
	}
	return func(c fiber.Ctx) error {
		claims, ok := c.Locals(claimsKey{}).(*Claims)
		if !ok {
			return fiber.ErrUnauthorized
		}
		if _, ok := allowed[claims.Role]; !ok {
			return fiber.ErrForbidden
		}
		return c.Next()
	}
}

func CurrentClaims(c fiber.Ctx) *Claims {
	claims, _ := c.Locals(claimsKey{}).(*Claims)
	return claims
}
