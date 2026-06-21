ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS refresh_token_rotation boolean NOT NULL DEFAULT true;
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS reuse_expiry_on_rotation boolean NOT NULL DEFAULT false;
