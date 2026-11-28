-- +goose Up
CREATE TABLE auth_password_resets (
 user_id UUID PRIMARY KEY REFERENCES auth_users(id) ON DELETE CASCADE,
 token_hash BYTEA NOT NULL UNIQUE CHECK(octet_length(token_hash)=32),
 expires_at TIMESTAMPTZ NOT NULL,
 last_sent_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE auth_login_rate_buckets DROP CONSTRAINT auth_login_rate_buckets_scope_check;
ALTER TABLE auth_login_rate_buckets ADD CONSTRAINT auth_login_rate_buckets_scope_check
 CHECK(scope IN ('ip','identifier','registration','verification_ip','verification_email','verification_confirm','availability','password_reset_ip','password_reset_email','password_reset_confirm'));

-- +goose Down
DROP TABLE auth_password_resets;
DELETE FROM auth_login_rate_buckets WHERE scope LIKE 'password_reset_%';
ALTER TABLE auth_login_rate_buckets DROP CONSTRAINT auth_login_rate_buckets_scope_check;
ALTER TABLE auth_login_rate_buckets ADD CONSTRAINT auth_login_rate_buckets_scope_check
 CHECK(scope IN ('ip','identifier','registration','verification_ip','verification_email','verification_confirm','availability'));
