-- Migration: V006__create_user_profiles_table.sql
-- Purpose: Server-backed user profile storage (AUTH-011) for display name, public handle,
--          bio/status, encrypted avatar reference, and directory discovery preferences.

CREATE TABLE IF NOT EXISTS user_profiles (
    user_id UUID PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
    display_name TEXT NOT NULL DEFAULT '',
    public_handle TEXT NOT NULL DEFAULT '',
    bio_status TEXT NOT NULL DEFAULT '',
    avatar_file_id TEXT NOT NULL DEFAULT '',
    avatar_sha256 TEXT NOT NULL DEFAULT '',
    allow_handle_discovery BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    version BIGINT NOT NULL DEFAULT 1
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_profiles_public_handle_lower
    ON user_profiles (LOWER(public_handle))
    WHERE public_handle <> '';

CREATE INDEX IF NOT EXISTS idx_user_profiles_discoverable
    ON user_profiles (allow_handle_discovery)
    WHERE allow_handle_discovery = TRUE;
