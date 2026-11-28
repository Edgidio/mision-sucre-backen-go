package auth

import (
	"strings"
	"testing"
)

func TestPasswordPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, password string
		valid          bool
	}{
		{"empty", "", false}, {"too short", "1234567", false},
		{"letters only", "abcdefgh", true}, {"numbers only", "123456789012345", true},
		{"long phrase", "una contraseña bastante más larga", true},
		{"SQL-like symbols remain data", "' OR 1=1; --", true},
		{"spaces preserved", "  abcdef  ", true},
		{"seven unicode characters", strings.Repeat("é", 7), false},
		{"eight unicode characters", strings.Repeat("🔑", 8), true},
		{"bcrypt boundary", strings.Repeat("a", 72), true},
		{"bcrypt byte overflow", strings.Repeat("a", 73), false},
		{"unicode byte overflow", strings.Repeat("🔑", 19), false},
		{"invalid utf8", "abcdefgh\xff", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidatePassword(tc.password) == nil; got != tc.valid {
				t.Fatalf("valid=%v; want %v", got, tc.valid)
			}
		})
	}
	password := " ' OR 1=1; -- "
	hash, err := HashPassword(password, 10)
	if err != nil || !CheckPassword(hash, password) || CheckPassword(hash, strings.TrimSpace(password)) {
		t.Fatal("password was changed or not hashed correctly")
	}
}
