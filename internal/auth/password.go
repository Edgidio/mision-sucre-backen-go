package auth

import (
	"errors"
	"golang.org/x/crypto/bcrypt"
	"unicode/utf8"
)

func ValidatePassword(password string) error {
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < 8 {
		return errors.New("Usa al menos 8 caracteres.")
	}
	// bcrypt is limited to 72 bytes; never silently truncate a password.
	if len(password) > 72 {
		return errors.New("La contraseña es demasiado larga: el límite es 72 bytes (algunos símbolos ocupan más de uno).")
	}
	return nil
}

func HashPassword(password string, cost int) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	if cost < 10 || cost > 14 {
		return "", errors.New("costo bcrypt fuera de rango")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	return string(hash), err
}

func CheckPassword(hash, password string) bool {
	if len(password) > 72 {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}
