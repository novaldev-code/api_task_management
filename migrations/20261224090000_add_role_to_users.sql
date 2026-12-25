-- Add an application role to users without rewriting or losing existing rows.
-- Existing accounts (including Phase 3 placeholder accounts) receive the safe
-- default role `user`; promotion to `admin` is an explicit database operation.
ALTER TABLE users
    ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'user';

ALTER TABLE users
    ADD CONSTRAINT users_role_check CHECK (role IN ('user', 'admin'));
