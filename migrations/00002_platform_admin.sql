-- +goose Up
-- Временный признак platform_admin до появления RBAC (этап 3).
-- После внедрения RBAC роль будет выражаться через членство/политики, а не
-- флагом персонального токена.
ALTER TABLE api_tokens ADD COLUMN is_platform_admin boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE api_tokens DROP COLUMN is_platform_admin;
