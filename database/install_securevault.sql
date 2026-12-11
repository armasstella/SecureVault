-- SecureVault installation for a fresh MySQL 9.4 instance.
-- Run as the installation administrator with a client that stops on the first error.
-- Before running, provision 'securevault_app'@'localhost' separately with REQUIRE SSL
-- and without global privileges or role grants. Keep its password outside this file.
-- CREATE DATABASE fails if securevault already exists. Use a dedicated empty instance.
-- Provision the three inactive users separately. Each generated UPDATE must report
-- provisioned_rows = 1 on first use.

CREATE DATABASE securevault CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
USE securevault;
SET NAMES utf8mb4 COLLATE utf8mb4_bin;

CREATE TABLE roles (
    code VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (code),
    CONSTRAINT ck_roles_code CHECK (code IN ('OPERATOR', 'AUTHORIZER', 'AUDITOR'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE users (
    id BIGINT NOT NULL AUTO_INCREMENT,
    username VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    role_code VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    password_hash VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL,
    encrypted_mfa_secret VARBINARY(128) DEFAULT NULL,
    last_mfa_step BIGINT NOT NULL DEFAULT -1,
    signing_public_key VARBINARY(512) DEFAULT NULL,
    signing_key_fingerprint VARBINARY(32) DEFAULT NULL,
    active TINYINT(1) NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_username (username),
    KEY fk_users_role (role_code),
    CONSTRAINT fk_users_role FOREIGN KEY (role_code) REFERENCES roles (code),
    CONSTRAINT ck_users_active CHECK (active IN (0, 1)),
    CONSTRAINT ck_users_mfa CHECK (
        last_mfa_step >= -1 AND (encrypted_mfa_secret IS NULL OR LENGTH(encrypted_mfa_secret) BETWEEN 48 AND 60)
    ),
    CONSTRAINT ck_users_provisioning CHECK (
        active = FALSE OR (
            password_hash IS NOT NULL AND CHAR_LENGTH(password_hash) > 0
            AND encrypted_mfa_secret IS NOT NULL
            AND (role_code = 'AUDITOR' OR signing_public_key IS NOT NULL)
        )
    ),
    CONSTRAINT ck_users_signing_key CHECK (
        (signing_public_key IS NULL AND signing_key_fingerprint IS NULL)
        OR (
            signing_public_key IS NOT NULL AND LENGTH(signing_public_key) > 0
            AND signing_key_fingerprint IS NOT NULL AND LENGTH(signing_key_fingerprint) = 32
        )
    ),
    CONSTRAINT ck_users_username CHECK (CHAR_LENGTH(username) BETWEEN 3 AND 32)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE orders (
    id VARBINARY(16) NOT NULL,
    operator_id BIGINT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    format_version TINYINT UNSIGNED NOT NULL DEFAULT 1,
    encrypted_data VARBINARY(8192) NOT NULL,
    encrypted_document MEDIUMBLOB NOT NULL,
    document_hash VARBINARY(32) NOT NULL,
    operator_signature VARBINARY(256) NOT NULL,
    operator_key_fingerprint VARBINARY(32) NOT NULL,
    status ENUM('PENDING', 'APPROVED', 'REJECTED') COLLATE utf8mb4_bin NOT NULL DEFAULT 'PENDING',
    authorizer_id BIGINT DEFAULT NULL,
    decided_at_ms BIGINT DEFAULT NULL,
    authorizer_signature VARBINARY(256) DEFAULT NULL,
    authorizer_key_fingerprint VARBINARY(32) DEFAULT NULL,
    PRIMARY KEY (id),
    KEY fk_orders_operator (operator_id),
    KEY fk_orders_authorizer (authorizer_id),
    KEY ix_orders_status_date (status, created_at_ms, id),
    CONSTRAINT fk_orders_authorizer FOREIGN KEY (authorizer_id) REFERENCES users (id),
    CONSTRAINT fk_orders_operator FOREIGN KEY (operator_id) REFERENCES users (id),
    CONSTRAINT ck_orders_data CHECK (LENGTH(encrypted_data) BETWEEN 29 AND 8192),
    CONSTRAINT ck_orders_decision CHECK (
        (
            status = 'PENDING' AND authorizer_id IS NULL AND decided_at_ms IS NULL
            AND authorizer_signature IS NULL AND authorizer_key_fingerprint IS NULL
        )
        OR (
            status IN ('APPROVED', 'REJECTED') AND authorizer_id IS NOT NULL
            AND authorizer_id <> operator_id AND decided_at_ms IS NOT NULL AND decided_at_ms >= created_at_ms
            AND authorizer_signature IS NOT NULL AND LENGTH(authorizer_signature) = 256
            AND authorizer_key_fingerprint IS NOT NULL AND LENGTH(authorizer_key_fingerprint) = 32
        )
    ),
    CONSTRAINT ck_orders_document CHECK (
        LENGTH(encrypted_document) BETWEEN 29 AND 5242908 AND LENGTH(document_hash) = 32
    ),
    CONSTRAINT ck_orders_format CHECK (format_version = 1 AND created_at_ms > 0),
    CONSTRAINT ck_orders_id CHECK (LENGTH(id) = 16),
    CONSTRAINT ck_orders_signature CHECK (
        LENGTH(operator_signature) = 256 AND LENGTH(operator_key_fingerprint) = 32
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE revoked_tokens (
    token_fingerprint VARBINARY(32) NOT NULL,
    user_id BIGINT NOT NULL,
    revoked_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    PRIMARY KEY (token_fingerprint),
    KEY fk_revoked_tokens_user (user_id),
    KEY ix_revoked_tokens_expiration (expires_at_ms),
    CONSTRAINT fk_revoked_tokens_user FOREIGN KEY (user_id) REFERENCES users (id),
    CONSTRAINT ck_revoked_tokens_dates CHECK (revoked_at_ms > 0 AND expires_at_ms > revoked_at_ms),
    CONSTRAINT ck_revoked_tokens_fingerprint CHECK (LENGTH(token_fingerprint) = 32)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE security_audit_log (
    id BIGINT NOT NULL,
    event_at_ms BIGINT NOT NULL,
    user_id BIGINT DEFAULT NULL,
    order_id VARBINARY(16) DEFAULT NULL,
    event_code VARCHAR(48) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    result ENUM('SUCCESS', 'REJECTED', 'ERROR') COLLATE utf8mb4_bin NOT NULL,
    previous_hash VARBINARY(32) NOT NULL,
    record_hash VARBINARY(32) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_security_audit_log_previous (previous_hash),
    UNIQUE KEY uq_security_audit_log_record (record_hash),
    KEY fk_security_audit_log_user (user_id),
    KEY fk_security_audit_log_order (order_id),
    KEY ix_security_audit_log_date (event_at_ms, id),
    CONSTRAINT fk_security_audit_log_order FOREIGN KEY (order_id) REFERENCES orders (id),
    CONSTRAINT fk_security_audit_log_user FOREIGN KEY (user_id) REFERENCES users (id),
    CONSTRAINT ck_security_audit_log_event CHECK (
        CHAR_LENGTH(event_code) BETWEEN 1 AND 48 AND result IN ('SUCCESS', 'REJECTED', 'ERROR')
    ),
    CONSTRAINT ck_security_audit_log_hash CHECK (LENGTH(previous_hash) = 32 AND LENGTH(record_hash) = 32),
    CONSTRAINT ck_security_audit_log_id_date CHECK (id > 0 AND event_at_ms > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE audit_chain_control (
    id TINYINT UNSIGNED NOT NULL,
    last_id BIGINT NOT NULL,
    last_hash VARBINARY(32) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT ck_audit_chain_control_head CHECK (last_id >= 0 AND LENGTH(last_hash) = 32),
    CONSTRAINT ck_audit_chain_control_id CHECK (id = 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

START TRANSACTION;
INSERT INTO roles (code) VALUES ('OPERATOR'), ('AUTHORIZER'), ('AUDITOR');
INSERT INTO users (id, username, role_code, active) VALUES
    (1, 'operator', 'OPERATOR', FALSE),
    (2, 'authorizer', 'AUTHORIZER', FALSE),
    (3, 'auditor', 'AUDITOR', FALSE);
INSERT INTO audit_chain_control (id, last_id, last_hash) VALUES (1, 0, UNHEX(REPEAT('00', 32)));
COMMIT;

GRANT SELECT ON securevault.roles TO 'securevault_app'@'localhost';
GRANT SELECT, UPDATE (last_mfa_step) ON securevault.users TO 'securevault_app'@'localhost';
GRANT SELECT,
    INSERT (created_at_ms, document_hash, encrypted_data, encrypted_document, format_version, id,
        operator_id, operator_key_fingerprint, operator_signature),
    UPDATE (authorizer_id, authorizer_key_fingerprint, authorizer_signature, decided_at_ms, status)
    ON securevault.orders TO 'securevault_app'@'localhost';
GRANT SELECT, INSERT ON securevault.revoked_tokens TO 'securevault_app'@'localhost';
GRANT SELECT, INSERT ON securevault.security_audit_log TO 'securevault_app'@'localhost';
GRANT SELECT, UPDATE (last_hash, last_id) ON securevault.audit_chain_control TO 'securevault_app'@'localhost';
