package config

import (
	"bytes"
	"encoding/base64"
	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"
	"net/url"
	"testing"
)

func exampleConfig(t *testing.T) Config {
	t.Helper()
	values, err := godotenv.Read("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	values["DB_PASSWORD"] = "test-password"
	values["JWT_SECRET_BASE64"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32))
	cfg, err := env.ParseAsWithOptions[Config](env.Options{Environment: values})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestConfiguration(t *testing.T) {
	cfg := exampleConfig(t)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"empty password", func(c *Config) { c.DBPassword = "" }},
		{"bad port", func(c *Config) { c.Port = 70000 }},
		{"weak key", func(c *Config) { c.JWTSecretBase64 = "YQ==" }},
		{"wildcard origin", func(c *Config) { c.Origins = []string{"*"} }},
		{"origin with path", func(c *Config) { c.Origins = []string{"http://localhost:4322/path"} }},
		{"zero timeout", func(c *Config) { c.DBTimeout = 0 }},
		{"production without tls", func(c *Config) { c.Environment = "production" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			tc.change(&c)
			if c.Validate() == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	cfg.Environment = "production"
	cfg.RecaptchaSecret = "production-test-fixture"
	cfg.DBSSLMode = "verify-full"
	cfg.Origins = []string{"https://universidad.example"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDatabaseURLEscapesCredentials(t *testing.T) {
	cfg := exampleConfig(t)
	cfg.DBPassword = "p@ss:/?#%&"
	u, err := url.Parse(cfg.DatabaseURL())
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	if password != cfg.DBPassword || u.Query().Get("sslmode") != "disable" {
		t.Fatal("connection values changed")
	}
}
