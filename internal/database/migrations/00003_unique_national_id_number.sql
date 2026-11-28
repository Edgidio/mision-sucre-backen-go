-- +goose Up
ALTER TABLE student_admission_applications ADD COLUMN national_id_type CHAR(1) NOT NULL DEFAULT 'V' CHECK (national_id_type IN ('V','E'));
ALTER TABLE student_admission_applications ADD COLUMN national_id_number VARCHAR(9);
UPDATE student_admission_applications SET national_id_number = regexp_replace(national_id, '^[VE]', '');
ALTER TABLE student_admission_applications ALTER COLUMN national_id_number SET NOT NULL;
CREATE UNIQUE INDEX student_admission_applications_national_id_number_key ON student_admission_applications(national_id_number);

-- +goose Down
DROP INDEX student_admission_applications_national_id_number_key;
ALTER TABLE student_admission_applications DROP COLUMN national_id_number;
ALTER TABLE student_admission_applications DROP COLUMN national_id_type;
