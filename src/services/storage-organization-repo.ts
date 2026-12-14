import type {
  Collection,
  CollectionUserAccess,
  Organization,
  OrganizationUser,
} from '../types';
import { OrganizationUserStatus, OrganizationUserType } from '../types';

// D1 rows for organizations / members / collections (T20261214-016).
// Permission decisions live in organization-access.ts; this file only
// reads and writes rows.

interface OrganizationRow {
  id: string;
  name: string;
  billing_email: string | null;
  public_key: string | null;
  private_key: string | null;
  created_at: string;
  updated_at: string;
}

interface OrganizationUserRow {
  id: string;
  organization_id: string;
  user_id: string | null;
  email: string;
  type: number;
  status: number;
  key: string | null;
  access_all: number;
  permissions: string | null;
  created_at: string;
  updated_at: string;
  user_name?: string | null;
}

interface CollectionRow {
  id: string;
  organization_id: string;
  name: string;
  external_id: string | null;
  created_at: string;
  updated_at: string;
}

interface CollectionUserRow {
  collection_id: string;
  organization_user_id: string;
  read_only: number;
  hide_passwords: number;
  manage: number;
}

function parseOrganization(row: OrganizationRow): Organization {
  return {
    id: row.id,
    name: row.name,
    billingEmail: row.billing_email,
    publicKey: row.public_key,
    privateKey: row.private_key,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export interface OrganizationUserWithName extends OrganizationUser {
  userName: string | null;
}

function parseOrganizationUser(row: OrganizationUserRow): OrganizationUserWithName {
  return {
    id: row.id,
    organizationId: row.organization_id,
    userId: row.user_id,
    email: row.email,
    type: row.type as OrganizationUserType,
    status: row.status as OrganizationUserStatus,
    key: row.key,
    accessAll: !!row.access_all,
    permissions: row.permissions,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    userName: row.user_name ?? null,
  };
}

function parseCollection(row: CollectionRow): Collection {
  return {
    id: row.id,
    organizationId: row.organization_id,
    name: row.name,
    externalId: row.external_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function parseCollectionUser(row: CollectionUserRow): CollectionUserAccess {
  return {
    collectionId: row.collection_id,
    organizationUserId: row.organization_user_id,
    readOnly: !!row.read_only,
    hidePasswords: !!row.hide_passwords,
    manage: !!row.manage,
  };
}

const ORG_USER_COLUMNS =
  'ou.id, ou.organization_id, ou.user_id, ou.email, ou.type, ou.status, ou.key, ' +
  'ou.access_all, ou.permissions, ou.created_at, ou.updated_at, u.name AS user_name';

export async function createOrganization(db: D1Database, org: Organization): Promise<void> {
  await db
    .prepare(
      'INSERT INTO organizations(id, name, billing_email, public_key, private_key, created_at, updated_at) ' +
      'VALUES(?, ?, ?, ?, ?, ?, ?)'
    )
    .bind(org.id, org.name, org.billingEmail, org.publicKey, org.privateKey, org.createdAt, org.updatedAt)
    .run();
}

export async function getOrganization(db: D1Database, id: string): Promise<Organization | null> {
  const row = await db
    .prepare('SELECT id, name, billing_email, public_key, private_key, created_at, updated_at FROM organizations WHERE id = ?')
    .bind(id)
    .first<OrganizationRow>();
  return row ? parseOrganization(row) : null;
}

export async function updateOrganization(db: D1Database, org: Organization): Promise<void> {
  await db
    .prepare('UPDATE organizations SET name = ?, billing_email = ?, public_key = ?, private_key = ?, updated_at = ? WHERE id = ?')
    .bind(org.name, org.billingEmail, org.publicKey, org.privateKey, org.updatedAt, org.id)
    .run();
}

export async function deleteOrganizationRow(db: D1Database, id: string): Promise<void> {
  await db.prepare('DELETE FROM organizations WHERE id = ?').bind(id).run();
}

export async function createOrganizationUser(db: D1Database, member: OrganizationUser): Promise<void> {
  await db
    .prepare(
      'INSERT INTO organization_users(id, organization_id, user_id, email, type, status, key, access_all, permissions, created_at, updated_at) ' +
      'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    )
    .bind(
      member.id,
      member.organizationId,
      member.userId,
      member.email,
      member.type,
      member.status,
      member.key,
      member.accessAll ? 1 : 0,
      member.permissions,
      member.createdAt,
      member.updatedAt
    )
    .run();
}

export async function saveOrganizationUser(db: D1Database, member: OrganizationUser): Promise<void> {
  await db
    .prepare(
      'UPDATE organization_users SET user_id = ?, email = ?, type = ?, status = ?, key = ?, ' +
      'access_all = ?, permissions = ?, updated_at = ? WHERE id = ? AND organization_id = ?'
    )
    .bind(
      member.userId,
      member.email,
      member.type,
      member.status,
      member.key,
      member.accessAll ? 1 : 0,
      member.permissions,
      member.updatedAt,
      member.id,
      member.organizationId
    )
    .run();
}

export async function deleteOrganizationUser(db: D1Database, organizationId: string, id: string): Promise<void> {
  await db
    .prepare('DELETE FROM organization_users WHERE id = ? AND organization_id = ?')
    .bind(id, organizationId)
    .run();
}

export async function getOrganizationUserById(
  db: D1Database,
  organizationId: string,
  id: string
): Promise<OrganizationUserWithName | null> {
  const row = await db
    .prepare(
      `SELECT ${ORG_USER_COLUMNS} FROM organization_users ou LEFT JOIN users u ON u.id = ou.user_id ` +
      'WHERE ou.id = ? AND ou.organization_id = ?'
    )
    .bind(id, organizationId)
    .first<OrganizationUserRow>();
  return row ? parseOrganizationUser(row) : null;
}

export async function getMembership(
  db: D1Database,
  organizationId: string,
  userId: string
): Promise<OrganizationUserWithName | null> {
  const row = await db
    .prepare(
      `SELECT ${ORG_USER_COLUMNS} FROM organization_users ou LEFT JOIN users u ON u.id = ou.user_id ` +
      'WHERE ou.organization_id = ? AND ou.user_id = ?'
    )
    .bind(organizationId, userId)
    .first<OrganizationUserRow>();
  return row ? parseOrganizationUser(row) : null;
}

export async function getMembershipByEmail(
  db: D1Database,
  organizationId: string,
  email: string
): Promise<OrganizationUserWithName | null> {
  const row = await db
    .prepare(
      `SELECT ${ORG_USER_COLUMNS} FROM organization_users ou LEFT JOIN users u ON u.id = ou.user_id ` +
      'WHERE ou.organization_id = ? AND lower(ou.email) = lower(?)'
    )
    .bind(organizationId, email)
    .first<OrganizationUserRow>();
  return row ? parseOrganizationUser(row) : null;
}

export async function listOrganizationUsers(
  db: D1Database,
  organizationId: string
): Promise<OrganizationUserWithName[]> {
  const res = await db
    .prepare(
      `SELECT ${ORG_USER_COLUMNS} FROM organization_users ou LEFT JOIN users u ON u.id = ou.user_id ` +
      'WHERE ou.organization_id = ? ORDER BY ou.created_at ASC'
    )
    .bind(organizationId)
    .all<OrganizationUserRow>();
  return (res.results || []).map(parseOrganizationUser);
}

/** Memberships for a user, including invites matched by email but not yet bound. */
export async function listMembershipsForUser(
  db: D1Database,
  userId: string,
  email: string
): Promise<Array<{ organization: Organization; member: OrganizationUserWithName }>> {
  const res = await db
    .prepare(
      'SELECT o.id AS o_id, o.name AS o_name, o.billing_email AS o_billing_email, ' +
      'o.public_key AS o_public_key, o.private_key AS o_private_key, ' +
      'o.created_at AS o_created_at, o.updated_at AS o_updated_at, ' +
      `${ORG_USER_COLUMNS} ` +
      'FROM organization_users ou ' +
      'INNER JOIN organizations o ON o.id = ou.organization_id ' +
      'LEFT JOIN users u ON u.id = ou.user_id ' +
      'WHERE ou.user_id = ? OR (ou.user_id IS NULL AND lower(ou.email) = lower(?)) ' +
      'ORDER BY o.created_at ASC'
    )
    .bind(userId, email)
    .all<OrganizationUserRow & Record<string, string | null>>();
  return (res.results || []).map((row) => ({
    organization: parseOrganization({
      id: String(row.o_id),
      name: String(row.o_name),
      billing_email: row.o_billing_email,
      public_key: row.o_public_key,
      private_key: row.o_private_key,
      created_at: String(row.o_created_at),
      updated_at: String(row.o_updated_at),
    }),
    member: parseOrganizationUser(row),
  }));
}

export async function listConfirmedMemberUserIds(db: D1Database, organizationId: string): Promise<string[]> {
  const res = await db
    .prepare(
      'SELECT user_id FROM organization_users WHERE organization_id = ? AND user_id IS NOT NULL AND status = ?'
    )
    .bind(organizationId, OrganizationUserStatus.Confirmed)
    .all<{ user_id: string }>();
  return (res.results || []).map((row) => row.user_id);
}

export async function createCollection(db: D1Database, collection: Collection): Promise<void> {
  await db
    .prepare(
      'INSERT INTO collections(id, organization_id, name, external_id, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?)'
    )
    .bind(collection.id, collection.organizationId, collection.name, collection.externalId, collection.createdAt, collection.updatedAt)
    .run();
}

export async function saveCollection(db: D1Database, collection: Collection): Promise<void> {
  await db
    .prepare('UPDATE collections SET name = ?, external_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?')
    .bind(collection.name, collection.externalId, collection.updatedAt, collection.id, collection.organizationId)
    .run();
}

export async function deleteCollection(db: D1Database, organizationId: string, id: string): Promise<void> {
  await db.prepare('DELETE FROM collections WHERE id = ? AND organization_id = ?').bind(id, organizationId).run();
}

export async function getCollection(
  db: D1Database,
  organizationId: string,
  id: string
): Promise<Collection | null> {
  const row = await db
    .prepare('SELECT id, organization_id, name, external_id, created_at, updated_at FROM collections WHERE id = ? AND organization_id = ?')
    .bind(id, organizationId)
    .first<CollectionRow>();
  return row ? parseCollection(row) : null;
}

export async function listCollections(db: D1Database, organizationId: string): Promise<Collection[]> {
  const res = await db
    .prepare(
      'SELECT id, organization_id, name, external_id, created_at, updated_at FROM collections ' +
      'WHERE organization_id = ? ORDER BY created_at ASC'
    )
    .bind(organizationId)
    .all<CollectionRow>();
  return (res.results || []).map(parseCollection);
}

export async function listCollectionAccessForMember(
  db: D1Database,
  organizationUserId: string
): Promise<CollectionUserAccess[]> {
  const res = await db
    .prepare(
      'SELECT collection_id, organization_user_id, read_only, hide_passwords, manage ' +
      'FROM collection_users WHERE organization_user_id = ?'
    )
    .bind(organizationUserId)
    .all<CollectionUserRow>();
  return (res.results || []).map(parseCollectionUser);
}

export async function listCollectionAccessForCollection(
  db: D1Database,
  collectionId: string
): Promise<CollectionUserAccess[]> {
  const res = await db
    .prepare(
      'SELECT collection_id, organization_user_id, read_only, hide_passwords, manage ' +
      'FROM collection_users WHERE collection_id = ?'
    )
    .bind(collectionId)
    .all<CollectionUserRow>();
  return (res.results || []).map(parseCollectionUser);
}

export async function setCollectionAccess(
  db: D1Database,
  access: CollectionUserAccess
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO collection_users(collection_id, organization_user_id, read_only, hide_passwords, manage) ' +
      'VALUES(?, ?, ?, ?, ?) ON CONFLICT(collection_id, organization_user_id) DO UPDATE SET ' +
      'read_only = excluded.read_only, hide_passwords = excluded.hide_passwords, manage = excluded.manage'
    )
    .bind(
      access.collectionId,
      access.organizationUserId,
      access.readOnly ? 1 : 0,
      access.hidePasswords ? 1 : 0,
      access.manage ? 1 : 0
    )
    .run();
}

export async function replaceMemberCollectionAccess(
  db: D1Database,
  organizationUserId: string,
  accesses: CollectionUserAccess[]
): Promise<void> {
  await db.prepare('DELETE FROM collection_users WHERE organization_user_id = ?').bind(organizationUserId).run();
  for (const access of accesses) {
    await setCollectionAccess(db, access);
  }
}

export async function replaceCollectionMemberAccess(
  db: D1Database,
  collectionId: string,
  accesses: CollectionUserAccess[]
): Promise<void> {
  await db.prepare('DELETE FROM collection_users WHERE collection_id = ?').bind(collectionId).run();
  for (const access of accesses) {
    await setCollectionAccess(db, access);
  }
}

export async function getCipherCollectionIds(db: D1Database, cipherId: string): Promise<string[]> {
  const res = await db
    .prepare('SELECT collection_id FROM collection_ciphers WHERE cipher_id = ? ORDER BY collection_id ASC')
    .bind(cipherId)
    .all<{ collection_id: string }>();
  return (res.results || []).map((row) => row.collection_id);
}

export async function getCipherCollectionIdsMap(
  db: D1Database,
  cipherIds: string[]
): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>();
  const unique = Array.from(new Set(cipherIds.filter(Boolean)));
  for (let i = 0; i < unique.length; i += 90) {
    const chunk = unique.slice(i, i + 90);
    const placeholders = chunk.map(() => '?').join(',');
    const res = await db
      .prepare(`SELECT collection_id, cipher_id FROM collection_ciphers WHERE cipher_id IN (${placeholders})`)
      .bind(...chunk)
      .all<{ collection_id: string; cipher_id: string }>();
    for (const row of res.results || []) {
      const list = out.get(row.cipher_id) || [];
      list.push(row.collection_id);
      out.set(row.cipher_id, list);
    }
  }
  return out;
}

export async function setCipherCollections(
  db: D1Database,
  cipherId: string,
  collectionIds: string[]
): Promise<void> {
  await db.prepare('DELETE FROM collection_ciphers WHERE cipher_id = ?').bind(cipherId).run();
  for (const collectionId of Array.from(new Set(collectionIds))) {
    await db
      .prepare('INSERT OR IGNORE INTO collection_ciphers(collection_id, cipher_id) VALUES(?, ?)')
      .bind(collectionId, cipherId)
      .run();
  }
}

export async function listOrganizationCipherIds(db: D1Database, organizationId: string): Promise<string[]> {
  const res = await db
    .prepare('SELECT id FROM ciphers WHERE organization_id = ?')
    .bind(organizationId)
    .all<{ id: string }>();
  return (res.results || []).map((row) => row.id);
}

export async function deleteOrganizationCiphers(db: D1Database, organizationId: string): Promise<void> {
  await db.prepare('DELETE FROM ciphers WHERE organization_id = ?').bind(organizationId).run();
}
