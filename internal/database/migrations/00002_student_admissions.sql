-- +goose Up
ALTER TABLE auth_login_rate_buckets DROP CONSTRAINT auth_login_rate_buckets_scope_check;
ALTER TABLE auth_login_rate_buckets ADD CONSTRAINT auth_login_rate_buckets_scope_check CHECK (scope IN ('ip', 'identifier', 'registration'));
ALTER TABLE auth_users ADD COLUMN email_verified_at TIMESTAMPTZ;

CREATE TABLE student_admission_applications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL UNIQUE REFERENCES auth_users(id) ON DELETE RESTRICT,
    national_id VARCHAR(10) NOT NULL UNIQUE,
    birth_date DATE NOT NULL,
    gender VARCHAR(16) NOT NULL CHECK (gender IN ('masculino','femenino')),
    marital_status VARCHAR(16),
    phone VARCHAR(32) NOT NULL,
    municipality VARCHAR(100),
    address TEXT NOT NULL,
    previous_degree VARCHAR(32) NOT NULL CHECK (previous_degree IN ('bachiller','tsu','licenciatura')),
    graduation_year SMALLINT NOT NULL CHECK (graduation_year BETWEEN 1950 AND 2100),
    graduation_institution VARCHAR(160) NOT NULL,
    program_interest VARCHAR(40) NOT NULL CHECK (program_interest IN ('administracion','educacion','informatica','enfermeria','contaduria')),
    motivation TEXT,
    status VARCHAR(32) NOT NULL DEFAULT 'pending_email_verification' CHECK (status IN ('pending_email_verification','submitted','under_review','accepted','rejected')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT student_admission_national_id_format CHECK (national_id ~ '^[VE][0-9]{5,9}$')
);
CREATE INDEX student_admission_status_time ON student_admission_applications(status, created_at DESC);

-- +goose Down
DROP TABLE student_admission_applications;
ALTER TABLE auth_users DROP COLUMN email_verified_at;
ALTER TABLE auth_login_rate_buckets DROP CONSTRAINT auth_login_rate_buckets_scope_check;
ALTER TABLE auth_login_rate_buckets ADD CONSTRAINT auth_login_rate_buckets_scope_check CHECK (scope IN ('ip', 'identifier'));
