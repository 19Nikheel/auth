-- Create registered client table if not exists
CREATE TABLE IF NOT EXISTS oauth2_registered_client (
    id varchar(100) NOT NULL,
    client_id varchar(100) NOT NULL,
    client_id_issued_at timestamp DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret varchar(200) DEFAULT NULL,
    client_secret_expires_at timestamp DEFAULT NULL,
    client_name varchar(200) NOT NULL,
    client_authentication_methods varchar(1000) NOT NULL,
    authorization_grant_types varchar(1000) NOT NULL,
    redirect_uris varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris varchar(1000) DEFAULT NULL,
    scopes varchar(1000) NOT NULL,
    client_settings varchar(2000) NOT NULL,
    token_settings varchar(2000) NOT NULL,
    CONSTRAINT pk_oauth2_registered_client PRIMARY KEY (id)
);

-- Create authorization consent table if not exists
CREATE TABLE IF NOT EXISTS oauth2_authorization_consent (
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorities varchar(1000) NOT NULL,
    CONSTRAINT pk_oauth2_authorization_consent PRIMARY KEY (registered_client_id, principal_name)
);

-- Create refresh token table if not exists
CREATE TABLE IF NOT EXISTS refresh_token (
    id UUID NOT NULL,
    current_jti varchar(255) NOT NULL UNIQUE,
    device_id varchar(255) NOT NULL,
    user_id UUID NOT NULL,
    client_id varchar(255) NOT NULL,
    scopes varchar(1000),
    created_at timestamp NOT NULL,
    expires_at timestamp NOT NULL,
    revoked boolean NOT NULL DEFAULT false,
    v1 varchar(255),
    v2 varchar(255),
    v3 varchar(255),
    version bigint NOT NULL DEFAULT 0,
    CONSTRAINT pk_refresh_token PRIMARY KEY (id),
    CONSTRAINT fk_refresh_token_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Create unique index for user and device id
CREATE UNIQUE INDEX IF NOT EXISTS idx_refresh_token_user_device ON refresh_token(user_id, device_id);
