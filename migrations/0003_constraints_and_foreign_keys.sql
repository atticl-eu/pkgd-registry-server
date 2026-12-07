-- 0003_constraints_and_foreign_keys.sql
-- Normalize role/tier alignment, clean orphaned references, and enforce FK cascades & CHECK constraints.

-- 1. Align users.role and users.tier
UPDATE users SET role = 'admin' WHERE tier = 'staff' AND role <> 'admin';
UPDATE users SET tier = 'staff' WHERE role = 'admin' AND tier <> 'staff';
UPDATE users SET role = 'user' WHERE role NOT IN ('user', 'moderator', 'admin');
UPDATE users SET tier = 'member' WHERE tier NOT IN ('member', 'supporter', 'partner', 'verified', 'staff');

-- Normalize package metadata and channel fields before adding CHECK constraints
UPDATE packages SET safety_status = 'safe' WHERE safety_status IS NULL OR safety_status NOT IN ('safe', 'unsure', 'malware');
UPDATE package_channels SET visibility = 'public' WHERE visibility NOT IN ('public', 'unlisted', 'private');
UPDATE package_channels SET enrollment_mode = 'open' WHERE enrollment_mode NOT IN ('open', 'requestable', 'invite_only');
UPDATE package_channels SET rollout_percent = LEAST(100, GREATEST(0, rollout_percent));
UPDATE channel_memberships SET status = 'pending' WHERE status NOT IN ('pending', 'approved', 'denied', 'revoked');
UPDATE organization_members SET role = 'member' WHERE role NOT IN ('owner', 'admin', 'maintainer', 'member');

-- Normalize legacy package_owners rows where package_name held '@ns/pkg'
UPDATE package_owners
SET
    namespace = split_part(package_name, '/', 1),
    package_name = split_part(package_name, '/', 2)
WHERE package_name LIKE '@%/%'
  AND NOT EXISTS (
      SELECT 1 FROM package_owners po2
      WHERE po2.namespace = split_part(package_owners.package_name, '/', 1)
        AND po2.package_name = split_part(package_owners.package_name, '/', 2)
  );

-- 2. Clean up any pre-existing orphaned rows before enforcing FKs
DELETE FROM package_yanks py WHERE NOT EXISTS (SELECT 1 FROM packages p WHERE p.name = py.package_name);
DELETE FROM webhooks w WHERE w.package_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM packages p WHERE p.name = w.package_id);
UPDATE package_yanks py SET yanked_by = NULL WHERE yanked_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = py.yanked_by);
UPDATE webhooks w SET created_by = NULL WHERE created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = w.created_by);
UPDATE channel_memberships cm SET reviewed_by = NULL WHERE reviewed_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = cm.reviewed_by);

-- 3. Enforce ON DELETE / ON UPDATE cascade rules on existing databases
DO $$
BEGIN
    -- api_tokens.user_id -> ON DELETE CASCADE
    ALTER TABLE api_tokens DROP CONSTRAINT IF EXISTS api_tokens_user_id_fkey;
    ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

    -- user_public_keys.user_id -> ON DELETE CASCADE
    ALTER TABLE user_public_keys DROP CONSTRAINT IF EXISTS user_public_keys_user_id_fkey;
    ALTER TABLE user_public_keys ADD CONSTRAINT user_public_keys_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

    -- package_owners.user_id -> ON DELETE SET NULL, org_id -> ON DELETE CASCADE
    ALTER TABLE package_owners DROP CONSTRAINT IF EXISTS package_owners_user_id_fkey;
    ALTER TABLE package_owners ADD CONSTRAINT package_owners_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

    ALTER TABLE package_owners DROP CONSTRAINT IF EXISTS package_owners_org_id_fkey;
    ALTER TABLE package_owners ADD CONSTRAINT package_owners_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE;

    -- package_channels.package_id -> ON UPDATE CASCADE ON DELETE CASCADE
    ALTER TABLE package_channels DROP CONSTRAINT IF EXISTS package_channels_package_id_fkey;
    ALTER TABLE package_channels ADD CONSTRAINT package_channels_package_id_fkey
        FOREIGN KEY (package_id) REFERENCES packages(name) ON UPDATE CASCADE ON DELETE CASCADE;

    -- package_yanks.package_name -> ON UPDATE CASCADE ON DELETE CASCADE, yanked_by -> ON DELETE SET NULL
    ALTER TABLE package_yanks DROP CONSTRAINT IF EXISTS package_yanks_package_name_fkey;
    ALTER TABLE package_yanks ADD CONSTRAINT package_yanks_package_name_fkey
        FOREIGN KEY (package_name) REFERENCES packages(name) ON UPDATE CASCADE ON DELETE CASCADE;

    ALTER TABLE package_yanks DROP CONSTRAINT IF EXISTS package_yanks_yanked_by_fkey;
    ALTER TABLE package_yanks ADD CONSTRAINT package_yanks_yanked_by_fkey
        FOREIGN KEY (yanked_by) REFERENCES users(id) ON DELETE SET NULL;

    -- webhooks.package_id -> ON UPDATE CASCADE ON DELETE CASCADE, created_by -> ON DELETE SET NULL
    ALTER TABLE webhooks DROP CONSTRAINT IF EXISTS webhooks_package_id_fkey;
    ALTER TABLE webhooks ADD CONSTRAINT webhooks_package_id_fkey
        FOREIGN KEY (package_id) REFERENCES packages(name) ON UPDATE CASCADE ON DELETE CASCADE;

    ALTER TABLE webhooks DROP CONSTRAINT IF EXISTS webhooks_created_by_fkey;
    ALTER TABLE webhooks ADD CONSTRAINT webhooks_created_by_fkey
        FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;

    -- channel_memberships.reviewed_by -> ON DELETE SET NULL
    ALTER TABLE channel_memberships DROP CONSTRAINT IF EXISTS channel_memberships_reviewed_by_fkey;
    ALTER TABLE channel_memberships ADD CONSTRAINT channel_memberships_reviewed_by_fkey
        FOREIGN KEY (reviewed_by) REFERENCES users(id) ON DELETE SET NULL;
END $$;

-- 4. Add CHECK constraints idempotently
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_users_role') THEN
        ALTER TABLE users ADD CONSTRAINT chk_users_role CHECK (role IN ('user', 'moderator', 'admin'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_users_tier') THEN
        ALTER TABLE users ADD CONSTRAINT chk_users_tier CHECK (tier IN ('member', 'supporter', 'partner', 'verified', 'staff'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_packages_safety_status') THEN
        ALTER TABLE packages ADD CONSTRAINT chk_packages_safety_status CHECK (safety_status IN ('safe', 'unsure', 'malware'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_channels_visibility') THEN
        ALTER TABLE package_channels ADD CONSTRAINT chk_channels_visibility CHECK (visibility IN ('public', 'unlisted', 'private'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_channels_enrollment') THEN
        ALTER TABLE package_channels ADD CONSTRAINT chk_channels_enrollment CHECK (enrollment_mode IN ('open', 'requestable', 'invite_only'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_channels_rollout') THEN
        ALTER TABLE package_channels ADD CONSTRAINT chk_channels_rollout CHECK (rollout_percent BETWEEN 0 AND 100);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_memberships_status') THEN
        ALTER TABLE channel_memberships ADD CONSTRAINT chk_memberships_status CHECK (status IN ('pending', 'approved', 'denied', 'revoked'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_org_members_role') THEN
        ALTER TABLE organization_members ADD CONSTRAINT chk_org_members_role CHECK (role IN ('owner', 'admin', 'maintainer', 'member'));
    END IF;
END $$;
