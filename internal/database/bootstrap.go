package database

import (
	"context"
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"golang.org/x/crypto/bcrypt"
	"mision-sucre/server/internal/config"
	"mision-sucre/server/internal/database/migrations"
)

const startupLockKey int64 = 519497613421

// Initialize serializes concurrent API starts, applies embedded migrations and creates the
// first super-admin once. The database records consumption before the lock is released.
func Initialize(ctx context.Context, pool *pgxpool.Pool, cfg config.Config) (bool, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return false, errors.New("no se pudo preparar la inicialización de PostgreSQL")
	}
	defer conn.Release()
	if _, err = conn.Exec(ctx, "SELECT pg_advisory_lock($1)", startupLockKey); err != nil {
		return false, errors.New("no se pudo bloquear la inicialización de PostgreSQL")
	}
	defer func() { _, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", startupLockKey) }()
	if err = applyMigrations(ctx, cfg); err != nil {
		return false, err
	}
	return seedSuperAdmin(ctx, conn.Conn(), cfg)
}

func applyMigrations(ctx context.Context, cfg config.Config) error {
	db, err := sql.Open("pgx", cfg.DatabaseURL())
	if err != nil {
		return errors.New("no se pudo abrir el migrador de PostgreSQL")
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err = db.PingContext(ctx); err != nil {
		return errors.New("no se pudo conectar el migrador a PostgreSQL")
	}
	if err = goose.SetDialect("postgres"); err != nil {
		return errors.New("no se pudo configurar el migrador de PostgreSQL")
	}
	goose.SetBaseFS(migrations.Files)
	if err = goose.UpContext(ctx, db, "."); err != nil {
		// Migration errors may include SQL literals or database details; avoid returning them to logs.
		return errors.New("no se pudieron aplicar las migraciones; revisa el registro de versiones y la conexión de PostgreSQL")
	}
	return nil
}

func seedSuperAdmin(ctx context.Context, db *pgx.Conn, cfg config.Config) (bool, error) {
	if err := cfg.ValidateBootstrap(); err != nil {
		return false, err
	}
	tx, err := db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, errors.New("no se pudo preparar el seed administrativo")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", startupLockKey+1); err != nil {
		return false, errors.New("no se pudo proteger el seed administrativo")
	}
	var consumed bool
	if err = tx.QueryRow(ctx, `SELECT completed_at IS NOT NULL FROM auth_bootstrap_state WHERE singleton = TRUE FOR UPDATE`).Scan(&consumed); err != nil {
		return false, errors.New("no se encontró el estado de inicialización de cuentas")
	}
	if consumed {
		return false, nil
	}

	// A manually provisioned super-admin also consumes the seed permanently.
	var existingID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM auth_users WHERE role_name = 'super_admin' LIMIT 1 FOR UPDATE`).Scan(&existingID)
	if err == nil {
		if _, err = tx.Exec(ctx, `UPDATE auth_bootstrap_state SET completed_at = now(), completed_by = $1 WHERE singleton = TRUE`, existingID); err != nil {
			return false, errors.New("no se pudo cerrar el seed administrativo")
		}
		if err = tx.Commit(ctx); err != nil {
			return false, errors.New("no se pudo guardar el estado del seed administrativo")
		}
		return false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, errors.New("no se pudo comprobar si ya existe el superadministrador")
	}
	if cfg.BootstrapUsername == "" {
		return false, errors.New("falta el seed inicial: completa SUPER_ADMIN_BOOTSTRAP_* en server/.env antes de iniciar la API")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(cfg.BootstrapPassword), cfg.BcryptCost)
	if err != nil {
		return false, errors.New("no se pudo proteger la contraseña del superadministrador")
	}
	var id string
	err = tx.QueryRow(ctx, `
		INSERT INTO auth_users (username, email, first_name, last_name, password_hash, role_name, national_id_number)
		VALUES (lower(btrim($1)), lower(btrim($2)), btrim($3), btrim($4), $5, 'super_admin', NULLIF($6,''))
		RETURNING id::text`, cfg.BootstrapUsername, cfg.BootstrapEmail, cfg.BootstrapFirstName, cfg.BootstrapLastName, string(hash), cfg.BootstrapNationalID).Scan(&id)
	if err != nil {
		return false, errors.New("no se pudo crear el superadministrador; verifica la unicidad del usuario y del correo")
	}
	if _, err = tx.Exec(ctx, `UPDATE auth_bootstrap_state SET completed_at = now(), completed_by = $1 WHERE singleton = TRUE`, id); err != nil {
		return false, errors.New("no se pudo guardar el estado del seed administrativo")
	}
	if err = tx.Commit(ctx); err != nil {
		return false, errors.New("no se pudo confirmar la creación del superadministrador")
	}
	return true, nil
}
