-- 0002_hash_api_tokens.sql
-- Migrate legacy plaintext api_tokens.token to SHA-256 token_hash with surrogate id PK and optional expires_at.

ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS id TEXT;
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS token_prefix TEXT;
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS token_hash TEXT;
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP;

-- Backfill SHA-256 hashes from any existing plaintext tokens
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'api_tokens' AND column_name = 'token'
    ) THEN
        UPDATE api_tokens
        SET
            id = COALESCE(id, encode(sha256(('id:' || token)::bytea), 'hex')),
            token_prefix = COALESCE(token_prefix, LEFT(token, 8)),
            token_hash = COALESCE(token_hash, encode(sha256(token::bytea), 'hex'))
        WHERE id IS NULL OR token_hash IS NULL OR token_prefix IS NULL;

        ALTER TABLE api_tokens DROP CONSTRAINT IF EXISTS api_tokens_pkey;
        ALTER TABLE api_tokens ALTER COLUMN id SET NOT NULL;
        ALTER TABLE api_tokens ALTER COLUMN token_prefix SET NOT NULL;
        ALTER TABLE api_tokens ALTER COLUMN token_hash SET NOT NULL;
        ALTER TABLE api_tokens ADD PRIMARY KEY (id);
        ALTER TABLE api_tokens DROP COLUMN token;
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_token_hash ON api_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user_id ON api_tokens(user_id);
