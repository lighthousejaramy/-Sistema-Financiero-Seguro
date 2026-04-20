-- ============================================================
-- SISTEMA FINANCIERO SEGURO - SCHEMA DE BASE DE DATOS
-- Amazon RDS PostgreSQL
-- ============================================================

-- EXTENSIONES
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ─── TABLA: ROLES ────────────────────────────────────────────
-- Roles del sistema con permisos definidos
CREATE TYPE user_role AS ENUM ('admin', 'operator', 'auditor', 'viewer');

-- ─── TABLA: USUARIOS ─────────────────────────────────────────
CREATE TABLE users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(50) UNIQUE NOT NULL,
    password_hash   TEXT NOT NULL,
    full_name       VARCHAR(100) NOT NULL,
    email           VARCHAR(100) UNIQUE NOT NULL,
    role            user_role NOT NULL DEFAULT 'viewer',
    active          BOOLEAN NOT NULL DEFAULT true,
    last_login      TIMESTAMP,
    failed_attempts INTEGER DEFAULT 0,
    locked_until    TIMESTAMP,
    created_at      TIMESTAMP DEFAULT NOW(),
    updated_at      TIMESTAMP DEFAULT NOW()
);

-- ─── TABLA: CUENTAS ──────────────────────────────────────────
CREATE TYPE account_type AS ENUM ('savings', 'checking', 'investment', 'credit');
CREATE TYPE account_status AS ENUM ('active', 'suspended', 'closed', 'frozen');

CREATE TABLE accounts (
    id              SERIAL PRIMARY KEY,
    account_number  VARCHAR(30) UNIQUE NOT NULL,
    account_type    account_type NOT NULL,
    owner_name      VARCHAR(100) NOT NULL,
    user_id         INTEGER REFERENCES users(id) ON DELETE SET NULL,
    balance         DECIMAL(15,2) NOT NULL DEFAULT 0.00,
    currency        CHAR(3) DEFAULT 'PEN',
    status          account_status DEFAULT 'active',
    opened_at       TIMESTAMP DEFAULT NOW(),
    created_at      TIMESTAMP DEFAULT NOW()
);

-- ─── TABLA: TRANSACCIONES ────────────────────────────────────
CREATE TYPE transaction_type AS ENUM ('deposit', 'withdrawal', 'transfer', 'fee', 'interest');

CREATE TABLE transactions (
    id              SERIAL PRIMARY KEY,
    account_id      INTEGER REFERENCES accounts(id),
    type            transaction_type NOT NULL,
    amount          DECIMAL(15,2) NOT NULL,
    description     TEXT,
    balance_after   DECIMAL(15,2) NOT NULL,
    created_by      INTEGER REFERENCES users(id),
    reference       VARCHAR(50) UNIQUE DEFAULT ('TXN' || floor(random()*1000000)::text),
    created_at      TIMESTAMP DEFAULT NOW()
);

-- ─── TABLA: AUDIT LOGS ───────────────────────────────────────
CREATE TABLE audit_logs (
    id              SERIAL PRIMARY KEY,
    user_id         INTEGER REFERENCES users(id),
    action          VARCHAR(100) NOT NULL,
    details         JSONB,
    ip_address      INET,
    user_agent      TEXT,
    created_at      TIMESTAMP DEFAULT NOW()
);

-- ─── TABLA: SESIONES ─────────────────────────────────────────
CREATE TABLE sessions (
    id              SERIAL PRIMARY KEY,
    user_id         INTEGER REFERENCES users(id),
    token_hash      TEXT NOT NULL,
    ip_address      INET,
    expires_at      TIMESTAMP NOT NULL,
    created_at      TIMESTAMP DEFAULT NOW()
);

-- ─── ÍNDICES ──────────────────────────────────────────────────
CREATE INDEX idx_transactions_account ON transactions(account_id);
CREATE INDEX idx_transactions_created ON transactions(created_at DESC);
CREATE INDEX idx_audit_user ON audit_logs(user_id);
CREATE INDEX idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX idx_audit_action ON audit_logs(action);
CREATE INDEX idx_accounts_user ON accounts(user_id);

-- ─── FUNCIÓN: actualizar updated_at automático ────────────────
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN NEW.updated_at = NOW(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_users_updated
BEFORE UPDATE ON users
FOR EACH ROW EXECUTE FUNCTION update_updated_at();

-- ─── DATOS INICIALES ──────────────────────────────────────────
-- Password: Admin@2024 (hash bcrypt)
INSERT INTO users (username, password_hash, full_name, email, role) VALUES
('admin', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J9bB7iG.e', 'Administrador Principal', 'admin@financiero.pe', 'admin'),
('operador1', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J9bB7iG.e', 'María López', 'mlopez@financiero.pe', 'operator'),
('auditor1', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J9bB7iG.e', 'Carlos Ramos', 'cramos@financiero.pe', 'auditor'),
('cliente1', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J9bB7iG.e', 'Juan Pérez', 'jperez@financiero.pe', 'viewer');

INSERT INTO accounts (account_number, account_type, owner_name, user_id, balance, status) VALUES
('ACC001-2024', 'savings', 'Juan Pérez', 4, 15750.50, 'active'),
('ACC002-2024', 'checking', 'María López', 2, 8200.00, 'active'),
('ACC003-2024', 'investment', 'Carlos Ramos', 3, 45000.00, 'active');

INSERT INTO transactions (account_id, type, amount, description, balance_after, created_by) VALUES
(1, 'deposit', 5000.00, 'Depósito inicial', 5000.00, 1),
(1, 'deposit', 10000.00, 'Transferencia bancaria', 15000.00, 1),
(1, 'deposit', 750.50, 'Intereses mensuales', 15750.50, 1),
(2, 'deposit', 8200.00, 'Nómina Enero', 8200.00, 1),
(3, 'deposit', 45000.00, 'Inversión inicial', 45000.00, 1);
