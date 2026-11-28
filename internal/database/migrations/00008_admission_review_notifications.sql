-- +goose Up
ALTER TABLE student_admission_applications DROP CONSTRAINT student_admission_applications_status_check;
ALTER TABLE student_admission_applications ADD CONSTRAINT student_admission_applications_status_check
 CHECK(status IN ('pending_email_verification','submitted','under_review','corrections_requested','accepted','rejected'));
ALTER TABLE student_admission_applications ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
CREATE TABLE admission_reviews (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 admission_id UUID NOT NULL REFERENCES student_admission_applications(id) ON DELETE CASCADE,
 actor_id UUID REFERENCES auth_users(id) ON DELETE SET NULL,
 actor_name TEXT NOT NULL,
 previous_status VARCHAR(32) NOT NULL,
 new_status VARCHAR(32) NOT NULL,
 note TEXT NOT NULL DEFAULT '',
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX admission_reviews_history ON admission_reviews(admission_id,id DESC);
CREATE TABLE user_notifications (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 user_id UUID NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
 role_name VARCHAR(40) NOT NULL REFERENCES auth_roles(name),
 kind VARCHAR(40) NOT NULL,
 title TEXT NOT NULL,
 body TEXT NOT NULL,
 href TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 read_at TIMESTAMPTZ
);
CREATE INDEX user_notifications_inbox ON user_notifications(user_id,role_name,id DESC);
CREATE INDEX user_notifications_unread ON user_notifications(user_id,role_name) WHERE read_at IS NULL;

-- +goose Down
DROP TABLE user_notifications;
DROP TABLE admission_reviews;
ALTER TABLE student_admission_applications DROP COLUMN version;
UPDATE student_admission_applications SET status='under_review' WHERE status='corrections_requested';
ALTER TABLE student_admission_applications DROP CONSTRAINT student_admission_applications_status_check;
ALTER TABLE student_admission_applications ADD CONSTRAINT student_admission_applications_status_check
 CHECK(status IN ('pending_email_verification','submitted','under_review','accepted','rejected'));
