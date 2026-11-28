-- +goose Up
ALTER TABLE auth_login_rate_buckets ALTER COLUMN scope TYPE VARCHAR(32);
-- +goose Down
DELETE FROM auth_login_rate_buckets WHERE scope LIKE 'verification_%';
ALTER TABLE auth_login_rate_buckets ALTER COLUMN scope TYPE VARCHAR(16);
