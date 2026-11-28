package auth

import (
	"bytes"
	"github.com/golang-jwt/jwt/v5"
	"strings"
	"testing"
	"time"
)

func TestTokensRejectInvalidCredentials(t *testing.T) {
	key := bytes.Repeat([]byte{42}, 32)
	svc := NewTokens(key, "issuer", "audience", time.Minute)
	valid, err := svc.Issue("user-1", "admin")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := svc.Verify(valid)
	if err != nil || claims.Subject != "user-1" || claims.Role != "admin" {
		t.Fatal("valid token rejected")
	}
	for _, tc := range []struct {
		name   string
		modify func(*Claims)
		method jwt.SigningMethod
		key    []byte
	}{
		{"expired", func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour)) }, jwt.SigningMethodHS256, key},
		{"missing expiry", func(c *Claims) { c.ExpiresAt = nil }, jwt.SigningMethodHS256, key},
		{"wrong issuer", func(c *Claims) { c.Issuer = "other" }, jwt.SigningMethodHS256, key},
		{"wrong audience", func(c *Claims) { c.Audience = jwt.ClaimStrings{"other"} }, jwt.SigningMethodHS256, key},
		{"missing subject", func(c *Claims) { c.Subject = "" }, jwt.SigningMethodHS256, key},
		{"wrong key", func(c *Claims) {}, jwt.SigningMethodHS256, bytes.Repeat([]byte{1}, 32)},
		{"wrong algorithm", func(c *Claims) {}, jwt.SigningMethodHS384, key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := *claims
			tc.modify(&c)
			raw, err := jwt.NewWithClaims(tc.method, c).SignedString(tc.key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.Verify(raw); err == nil {
				t.Fatal("invalid token accepted")
			}
		})
	}
	if _, err := svc.Verify("invalid"); err == nil {
		t.Fatal("malformed token accepted")
	}
}

func TestPasswordHash(t *testing.T) {
	password := "una-clave-de-prueba-2026"
	hash, err := HashPassword(password, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hash == password || !CheckPassword(hash, password) || CheckPassword(hash, "incorrecta") {
		t.Fatal("password check failed")
	}
	if _, err := HashPassword(strings.Repeat("a", 73), 10); err == nil {
		t.Fatal("overlong password accepted")
	}
	if _, err := HashPassword("corta", 10); err == nil {
		t.Fatal("short password accepted")
	}
}
