-- 0004_indexes.sql
-- Indexes for case-insensitive lookups, foreign-key filters, and hot query paths.

-- Existing baseline indexes
CREATE INDEX IF NOT EXISTS idx_pat_token_hash ON personal_access_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_pat_user_id ON personal_access_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_channels_pkg ON package_channels(package_id);
CREATE INDEX IF NOT EXISTS idx_channels_pkg_target_ver ON package_channels(package_id, target_version);
CREATE INDEX IF NOT EXISTS idx_channel_memberships_user_id ON channel_memberships(user_id);
CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id);
CREATE INDEX IF NOT EXISTS idx_org_tokens_hash ON organization_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_org_name ON organizations(name);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_package_yanks_pkg ON package_yanks(package_name);
CREATE INDEX IF NOT EXISTS idx_webhooks_pkg ON webhooks(package_id);
CREATE INDEX IF NOT EXISTS idx_webhooks_org ON webhooks(org_id);

-- Newly added indexes for hot lookup & sort paths
CREATE INDEX IF NOT EXISTS idx_packages_namespace ON packages(namespace);
CREATE INDEX IF NOT EXISTS idx_packages_updated_at_desc ON packages(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_package_owners_user_id ON package_owners(user_id);
CREATE INDEX IF NOT EXISTS idx_package_owners_org_id ON package_owners(org_id);
CREATE INDEX IF NOT EXISTS idx_user_public_keys_user_id ON user_public_keys(user_id);

-- Functional unique indexes for case-insensitive username & org name queries
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT LOWER(name) FROM organizations GROUP BY LOWER(name) HAVING COUNT(*) > 1
    ) THEN
        CREATE UNIQUE INDEX IF NOT EXISTS idx_org_name_lower ON organizations(LOWER(name));
    ELSE
        CREATE INDEX IF NOT EXISTS idx_org_name_lower ON organizations(LOWER(name));
    END IF;

    IF NOT EXISTS (
        SELECT LOWER(username) FROM users GROUP BY LOWER(username) HAVING COUNT(*) > 1
    ) THEN
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users(LOWER(username));
    ELSE
        CREATE INDEX IF NOT EXISTS idx_users_username_lower ON users(LOWER(username));
    END IF;
END $$;
