-- 0001_initial_schema.sql
-- Idempotent baseline schema for pkgd-registry-server (PostgreSQL 15+)

CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    badges TEXT NOT NULL DEFAULT '[]',
    tier TEXT NOT NULL DEFAULT 'member',
    bio TEXT DEFAULT '',
    avatar_url TEXT,
    github_url TEXT,
    twitter_url TEXT,
    website_url TEXT,
    is_verified BOOLEAN DEFAULT FALSE,
    is_suspended BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS api_tokens (
    token TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT DEFAULT 'Default Token',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS personal_access_tokens (
    id TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    scopes TEXT NOT NULL,
    expires_at TIMESTAMP,
    last_used_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS organizations (
    id BIGSERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    bio TEXT DEFAULT '',
    avatar_url TEXT,
    website_url TEXT,
    is_verified BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS organization_members (
    org_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'member',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS organization_tokens (
    id TEXT PRIMARY KEY,
    org_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    scopes TEXT NOT NULL,
    expires_at TIMESTAMP,
    last_used_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS package_owners (
    package_name TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT '@global',
    user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    org_id BIGINT REFERENCES organizations(id) ON DELETE CASCADE,
    PRIMARY KEY (package_name, namespace)
);

CREATE TABLE IF NOT EXISTS packages (
    name TEXT PRIMARY KEY,
    namespace TEXT DEFAULT '@global',
    package_name TEXT,
    downloads BIGINT DEFAULT 0,
    is_verified BOOLEAN DEFAULT FALSE,
    safety_status TEXT DEFAULT 'safe',
    is_deprecated BOOLEAN DEFAULT FALSE,
    deprecation_message TEXT DEFAULT '',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS package_channels (
    id BIGSERIAL PRIMARY KEY,
    package_id TEXT NOT NULL REFERENCES packages(name) ON UPDATE CASCADE ON DELETE CASCADE,
    name TEXT NOT NULL,
    visibility TEXT NOT NULL DEFAULT 'public',
    enrollment_mode TEXT NOT NULL DEFAULT 'open',
    rollout_percent INTEGER NOT NULL DEFAULT 100,
    target_version TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(package_id, name)
);

CREATE TABLE IF NOT EXISTS channel_memberships (
    channel_id BIGINT NOT NULL REFERENCES package_channels(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending',
    request_note TEXT,
    reviewed_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (channel_id, user_id)
);

CREATE TABLE IF NOT EXISTS user_public_keys (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS package_yanks (
    package_name TEXT NOT NULL REFERENCES packages(name) ON UPDATE CASCADE ON DELETE CASCADE,
    version TEXT NOT NULL,
    yanked_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    reason TEXT DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (package_name, version)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    actor_id BIGINT,
    actor_name TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    details TEXT DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS webhooks (
    id BIGSERIAL PRIMARY KEY,
    package_id TEXT REFERENCES packages(name) ON UPDATE CASCADE ON DELETE CASCADE,
    org_id BIGINT REFERENCES organizations(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    events TEXT NOT NULL DEFAULT '["publish","yank","transfer"]',
    secret TEXT,
    created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Legacy upgrade compatibility for pre-migration databases
ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user';
ALTER TABLE users ADD COLUMN IF NOT EXISTS badges TEXT NOT NULL DEFAULT '[]';
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS github_url TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS twitter_url TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS website_url TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_verified BOOLEAN DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_suspended BOOLEAN DEFAULT FALSE;
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS name TEXT DEFAULT 'Default Token';
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS safety_status TEXT DEFAULT 'safe';
ALTER TABLE packages ADD COLUMN IF NOT EXISTS namespace TEXT DEFAULT '@global';
ALTER TABLE packages ADD COLUMN IF NOT EXISTS package_name TEXT;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS is_deprecated BOOLEAN DEFAULT FALSE;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS deprecation_message TEXT DEFAULT '';
ALTER TABLE package_owners ADD COLUMN IF NOT EXISTS namespace TEXT DEFAULT '@global';
ALTER TABLE package_owners ADD COLUMN IF NOT EXISTS org_id BIGINT REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE package_owners ALTER COLUMN user_id DROP NOT NULL;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.table_constraints
        WHERE constraint_name = 'package_owners_pkey' AND table_name = 'package_owners'
    ) THEN
        IF (
            SELECT count(*) FROM information_schema.key_column_usage
            WHERE table_name = 'package_owners' AND constraint_name = 'package_owners_pkey'
        ) = 1 THEN
            ALTER TABLE package_owners DROP CONSTRAINT package_owners_pkey;
            ALTER TABLE package_owners ADD PRIMARY KEY (package_name, namespace);
        END IF;
    END IF;
END $$;
