-- +goose Up
ALTER TABLE auth_users ADD COLUMN national_id_number VARCHAR(9) UNIQUE
 CHECK (national_id_number ~ '^[0-9]{5,9}$');
UPDATE auth_users u SET national_id_number=a.national_id_number
 FROM student_admission_applications a WHERE a.user_id=u.id;

CREATE TABLE auth_user_roles (
 user_id UUID NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
 role_name VARCHAR(40) NOT NULL REFERENCES auth_roles(name),
 PRIMARY KEY(user_id,role_name)
);
INSERT INTO auth_user_roles SELECT id,role_name FROM auth_users;
-- Retain role_name as the provisioning/seed role; memberships authorize access.
-- +goose StatementBegin
CREATE FUNCTION provision_initial_role() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO auth_user_roles(user_id,role_name) VALUES(NEW.id,NEW.role_name);
 RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER provision_initial_role AFTER INSERT ON auth_users
 FOR EACH ROW EXECUTE FUNCTION provision_initial_role();

ALTER TABLE auth_sessions ADD COLUMN selected_role VARCHAR(40) REFERENCES auth_roles(name);
UPDATE auth_sessions s SET selected_role=u.role_name FROM auth_users u WHERE u.id=s.user_id;

CREATE TABLE auth_role_changes (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 actor_id UUID REFERENCES auth_users(id) ON DELETE SET NULL,
 user_id UUID REFERENCES auth_users(id) ON DELETE SET NULL,
 previous_roles TEXT[] NOT NULL,
 new_roles TEXT[] NOT NULL,
 occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE auth_login_rate_buckets DROP CONSTRAINT auth_login_rate_buckets_scope_check;
ALTER TABLE auth_login_rate_buckets ADD CONSTRAINT auth_login_rate_buckets_scope_check
 CHECK(scope IN ('ip','identifier','registration','verification_ip','verification_email','verification_confirm','availability'));

-- +goose Down
DELETE FROM auth_login_rate_buckets WHERE scope='availability';
ALTER TABLE auth_login_rate_buckets DROP CONSTRAINT auth_login_rate_buckets_scope_check;
ALTER TABLE auth_login_rate_buckets ADD CONSTRAINT auth_login_rate_buckets_scope_check
 CHECK(scope IN ('ip','identifier','registration','verification_ip','verification_email','verification_confirm'));
DROP TABLE auth_role_changes;
ALTER TABLE auth_sessions DROP COLUMN selected_role;
DROP TRIGGER provision_initial_role ON auth_users;
DROP FUNCTION provision_initial_role();
DROP TABLE auth_user_roles;
ALTER TABLE auth_users DROP COLUMN national_id_number;
