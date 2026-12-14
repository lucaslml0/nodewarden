PRAGMA foreign_keys = ON;

-- Organizations / roles (T20261214-016 milestone 2).
-- Keep in sync with src/services/storage-schema.ts (SCHEMA_STATEMENTS),
-- bump STORAGE_SCHEMA_VERSION in src/services/storage.ts, and keep
-- backup export/import (backup-archive.ts / backup-import.ts) in step.
-- Backward compatible: personal ciphers keep organization_id NULL.

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  billing_email TEXT,
  public_key TEXT,
  private_key TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- type: Owner=0, Admin=1, User=2, Manager=3 (Bitwarden OrganizationUserType)
-- status: Invited=0, Accepted=1, Confirmed=2, Revoked=-1
-- key: organization symmetric key encrypted with the member public key
-- (RSA-OAEP EncString), written at confirm time, NULL before that.
CREATE TABLE IF NOT EXISTS organization_users (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  user_id TEXT,
  email TEXT NOT NULL,
  type INTEGER NOT NULL DEFAULT 2,
  status INTEGER NOT NULL DEFAULT 0,
  key TEXT,
  access_all INTEGER NOT NULL DEFAULT 0,
  permissions TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (organization_id, email),
  FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_organization_users_org ON organization_users(organization_id);
CREATE INDEX IF NOT EXISTS idx_organization_users_user ON organization_users(user_id);
CREATE INDEX IF NOT EXISTS idx_organization_users_email ON organization_users(email);

CREATE TABLE IF NOT EXISTS collections (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  name TEXT NOT NULL,
  external_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_collections_org ON collections(organization_id);

CREATE TABLE IF NOT EXISTS collection_users (
  collection_id TEXT NOT NULL,
  organization_user_id TEXT NOT NULL,
  read_only INTEGER NOT NULL DEFAULT 0,
  hide_passwords INTEGER NOT NULL DEFAULT 0,
  manage INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (collection_id, organization_user_id),
  FOREIGN KEY (collection_id) REFERENCES collections(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_user_id) REFERENCES organization_users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_collection_users_org_user ON collection_users(organization_user_id);

CREATE TABLE IF NOT EXISTS collection_ciphers (
  collection_id TEXT NOT NULL,
  cipher_id TEXT NOT NULL,
  PRIMARY KEY (collection_id, cipher_id),
  FOREIGN KEY (collection_id) REFERENCES collections(id) ON DELETE CASCADE,
  FOREIGN KEY (cipher_id) REFERENCES ciphers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_collection_ciphers_cipher ON collection_ciphers(cipher_id);

ALTER TABLE ciphers ADD COLUMN organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_ciphers_org_updated ON ciphers(organization_id, updated_at);
