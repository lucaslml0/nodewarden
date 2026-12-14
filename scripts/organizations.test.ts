import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';

import { handleOrganizationRoute } from '../src/handlers/organizations';
import {
  handleCreateCipher,
  handleDeleteCipher,
  handleGetCipher,
  handleGetCiphers,
  handleShareCipher,
  handleUpdateCipher,
  handleUpdateCipherCollections,
} from '../src/handlers/ciphers';
import { AuthService } from '../src/services/auth';
import { handleSync } from '../src/handlers/sync';
import { handleGetProfile } from '../src/handlers/accounts';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { buildBackupArchive, parseBackupArchive, validateBackupPayloadContents } from '../src/services/backup-archive';
import type { Env, User } from '../src/types';

// Minimal D1 shim over node:sqlite, enough for prepare/bind/run/first/all/batch.
function makeDb(sqlite: DatabaseSync): D1Database {
  const prepare = (sql: string) => {
    let bound: unknown[] = [];
    const stmt: any = {
      bind: (...values: unknown[]) => {
        bound = values.map((v) => (v === undefined ? null : v));
        return stmt;
      },
      run: async () => {
        const result = sqlite.prepare(sql).run(...(bound as any[]));
        return { success: true, meta: { changes: Number(result.changes) } };
      },
      first: async () => sqlite.prepare(sql).get(...(bound as any[])) ?? null,
      all: async () => ({ results: sqlite.prepare(sql).all(...(bound as any[])) }),
    };
    return stmt;
  };
  return {
    prepare,
    batch: async (statements: any[]) => {
      const out = [];
      for (const stmt of statements) out.push(await stmt.run());
      return out;
    },
  } as unknown as D1Database;
}

const ENC = '2.aaaa|bbbb|cccc';
const now = new Date().toISOString();

function seedUser(sqlite: DatabaseSync, id: string, email: string, passwordHash = 'x'): User {
  sqlite.prepare(
    `INSERT INTO users(id, email, name, master_password_hash, key, private_key, public_key,
       kdf_type, kdf_iterations, security_stamp, role, status, created_at, updated_at)
     VALUES(?, ?, ?, ?, ?, ?, ?, 0, 600000, 'stamp', 'user', 'active', ?, ?)`
  ).run(id, email, id, passwordHash, ENC, ENC, 'fake-public-key', now, now);
  return { id, email, name: id } as User;
}

function req(path: string, method: string, body?: unknown): Request {
  return new Request(`http://localhost${path}`, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function orgCall(
  env: Env, user: User, path: string, method: string, body?: unknown
): Promise<{ status: number; json: any }> {
  const response = await handleOrganizationRoute(req(path, method, body), env, user.id, user, path, method);
  assert.ok(response, `no route for ${method} ${path}`);
  const text = await response.text();
  return { status: response.status, json: text ? JSON.parse(text) : null };
}

test('organizations: invite/accept/confirm, collections, cipher permission matrix', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8'));
  sqlite.exec(readFileSync(new URL('../migrations/0002_organizations.sql', import.meta.url), 'utf8'));
  const env = { DB: makeDb(sqlite), JWT_SECRET: 'test-secret' } as unknown as Env;
  await ensureStorageSchema(env.DB);

  const ownerHash = await new AuthService(env).hashPasswordServer('owner-client-hash');
  const owner = seedUser(sqlite, 'owner', 'owner@example.test', ownerHash);
  const admin = seedUser(sqlite, 'admin', 'admin@example.test');
  const manager = seedUser(sqlite, 'manager', 'manager@example.test');
  const member = seedUser(sqlite, 'member', 'member@example.test');
  const outsider = seedUser(sqlite, 'outsider', 'outsider@example.test');

  // Create organization + default collection.
  const created = await orgCall(env, owner, '/api/organizations', 'POST', {
    name: 'Acme', billingEmail: 'owner@example.test', key: ENC,
    keys: { publicKey: 'org-public-key', encryptedPrivateKey: ENC },
    collectionName: ENC,
  });
  assert.equal(created.status, 200);
  const orgId = created.json.id as string;
  assert.ok(orgId);

  const ownerCollections = await orgCall(env, owner, `/api/organizations/${orgId}/collections`, 'GET');
  assert.equal(ownerCollections.json.data.length, 1);
  const collectionId = ownerCollections.json.data[0].id as string;

  // Outsider sees nothing.
  assert.equal((await orgCall(env, outsider, `/api/organizations/${orgId}`, 'GET')).status, 404);
  assert.equal((await orgCall(env, outsider, '/api/organizations', 'GET')).json.data.length, 0);

  // Invite member as read-only + hidePasswords on the collection.
  const invite = await orgCall(env, owner, `/api/organizations/${orgId}/users/invite`, 'POST', {
    emails: ['member@example.test'], type: 2, accessAll: false,
    collections: [{ id: collectionId, readOnly: true, hidePasswords: true, manage: false }],
  });
  assert.equal(invite.status, 200);
  const memberOrgUserId = invite.json.data[0].id as string;
  assert.equal(invite.json.data[0].status, 0);

  // Owner creates an organization cipher.
  const cipherResponse = await handleCreateCipher(req('/api/ciphers', 'POST', {
    type: 1, name: ENC, organizationId: orgId, collectionIds: [collectionId],
    login: { username: ENC, password: ENC },
  }), env, owner.id);
  assert.equal(cipherResponse.status, 200);
  const orgCipher = await cipherResponse.json() as any;
  assert.equal(orgCipher.organizationId, orgId);
  assert.deepEqual(orgCipher.collectionIds, [collectionId]);

  // Unconfirmed member cannot see it.
  assert.equal((await handleGetCipher(req('/x', 'GET'), env, member.id, orgCipher.id)).status, 404);
  // Confirm before accept is rejected.
  assert.equal(
    (await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}/confirm`, 'POST', { key: ENC })).status,
    400
  );
  // Accept + public key + confirm.
  const accepted = await orgCall(env, member, `/api/organizations/${orgId}/accept`, 'POST', {});
  assert.equal(accepted.json.status, 1);
  const pub = await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}/public-key`, 'GET');
  assert.equal(pub.json.publicKey, 'fake-public-key');
  const confirmed = await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}/confirm`, 'POST', { key: ENC });
  assert.equal(confirmed.json.status, 2);

  // Read-only + hidePasswords matrix cell.
  const memberView = await handleGetCipher(req('/x', 'GET'), env, member.id, orgCipher.id);
  assert.equal(memberView.status, 200);
  const memberCipher = await memberView.json() as any;
  assert.equal(memberCipher.edit, false);
  assert.equal(memberCipher.viewPassword, false);
  assert.equal(memberCipher.permissions.delete, false);
  assert.equal(
    (await handleUpdateCipher(req('/x', 'PUT', { type: 1, name: ENC }), env, member.id, orgCipher.id)).status,
    403
  );
  assert.equal((await handleDeleteCipher(req('/x', 'PUT'), env, member.id, orgCipher.id)).status, 403);
  assert.equal((await handleGetCipher(req('/x', 'GET'), env, outsider.id, orgCipher.id)).status, 404);

  // Grant writable access: member can edit, still cannot delete owner's cipher.
  const grant = await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}`, 'PUT', {
    type: 2, accessAll: false,
    collections: [{ id: collectionId, readOnly: false, hidePasswords: false, manage: false }],
  });
  assert.equal(grant.status, 200);
  assert.equal(
    (await handleUpdateCipher(req('/x', 'PUT', { type: 1, name: ENC, login: { username: ENC } }), env, member.id, orgCipher.id)).status,
    200
  );
  assert.equal((await handleDeleteCipher(req('/x', 'PUT'), env, member.id, orgCipher.id)).status, 403);

  // Member creates own org cipher and can delete it.
  const ownResponse = await handleCreateCipher(req('/api/ciphers', 'POST', {
    type: 1, name: ENC, organizationId: orgId, collectionIds: [collectionId],
  }), env, member.id);
  assert.equal(ownResponse.status, 200);
  const ownCipher = await ownResponse.json() as any;
  assert.equal((await handleDeleteCipher(req('/x', 'PUT'), env, member.id, ownCipher.id)).status, 200);

  // Manager with manage on the collection: can delete, cannot create/delete collections.
  const managerInvite = await orgCall(env, owner, `/api/organizations/${orgId}/users/invite`, 'POST', {
    emails: ['manager@example.test'], type: 3, accessAll: false,
    collections: [{ id: collectionId, readOnly: false, hidePasswords: false, manage: true }],
  });
  const managerOrgUserId = managerInvite.json.data[0].id as string;
  await orgCall(env, manager, `/api/organizations/${orgId}/accept`, 'POST', {});
  await orgCall(env, owner, `/api/organizations/${orgId}/users/${managerOrgUserId}/confirm`, 'POST', { key: ENC });
  assert.equal(
    (await orgCall(env, manager, `/api/organizations/${orgId}/collections`, 'POST', { name: ENC })).status,
    403
  );
  assert.equal(
    (await orgCall(env, manager, `/api/organizations/${orgId}/collections/${collectionId}`, 'PUT', { name: ENC })).status,
    200
  );
  assert.equal(
    (await orgCall(env, manager, `/api/organizations/${orgId}/collections/${collectionId}`, 'DELETE')).status,
    403
  );
  assert.equal((await handleDeleteCipher(req('/x', 'PUT'), env, manager.id, orgCipher.id)).status, 200);

  // Admin: cannot delete org, cannot invite/grant owner, cannot manage owner.
  const adminInvite = await orgCall(env, owner, `/api/organizations/${orgId}/users/invite`, 'POST', {
    emails: ['admin@example.test'], type: 1, accessAll: true, collections: [],
  });
  const adminOrgUserId = adminInvite.json.data[0].id as string;
  await orgCall(env, admin, `/api/organizations/${orgId}/accept`, 'POST', {});
  await orgCall(env, owner, `/api/organizations/${orgId}/users/${adminOrgUserId}/confirm`, 'POST', { key: ENC });
  assert.equal(
    (await orgCall(env, admin, `/api/organizations/${orgId}`, 'DELETE', { masterPasswordHash: 'owner-client-hash' })).status,
    403
  );
  assert.equal(
    (await orgCall(env, admin, `/api/organizations/${orgId}/users/invite`, 'POST', { emails: ['x@example.test'], type: 0 })).status,
    403
  );
  const members = await orgCall(env, admin, `/api/organizations/${orgId}/users`, 'GET');
  const ownerOrgUserId = members.json.data.find((m: any) => m.type === 0).id as string;
  assert.equal(
    (await orgCall(env, admin, `/api/organizations/${orgId}/users/${ownerOrgUserId}`, 'PUT', { type: 2 })).status,
    403
  );
  // Last owner cannot be demoted even by the owner.
  assert.equal(
    (await orgCall(env, owner, `/api/organizations/${orgId}/users/${ownerOrgUserId}`, 'PUT', { type: 2 })).status,
    400
  );

  // Share a personal cipher into the organization.
  const personalResponse = await handleCreateCipher(req('/api/ciphers', 'POST', {
    type: 1, name: ENC, login: { username: ENC },
  }), env, owner.id);
  const personalCipher = await personalResponse.json() as any;
  assert.equal(personalCipher.organizationId, null);
  const shared = await handleShareCipher(req('/x', 'PUT', {
    collectionIds: [collectionId],
    cipher: { organizationId: orgId, type: 1, name: ENC, login: { username: ENC } },
  }), env, owner.id, personalCipher.id);
  assert.equal(shared.status, 200);
  const sharedJson = await shared.json() as any;
  assert.equal(sharedJson.organizationId, orgId);
  assert.equal((await handleGetCipher(req('/x', 'GET'), env, member.id, personalCipher.id)).status, 200);

  // Personal list must not contain organization ciphers.
  const listResponse = await handleGetCiphers(req('/api/ciphers', 'GET'), env, owner.id);
  const list = await listResponse.json() as any;
  assert.ok(!list.data.some((c: any) => c.id === personalCipher.id));

  // Collections reassignment endpoint.
  const second = await orgCall(env, owner, `/api/organizations/${orgId}/collections`, 'POST', { name: ENC });
  const secondCollectionId = second.json.id as string;
  const moved = await handleUpdateCipherCollections(
    req('/x', 'PUT', { collectionIds: [secondCollectionId] }), env, owner.id, personalCipher.id
  );
  assert.equal(moved.status, 200);
  assert.deepEqual(((await moved.json()) as any).collectionIds, [secondCollectionId]);
  // Member has no access to the second collection now.
  assert.equal((await handleGetCipher(req('/x', 'GET'), env, member.id, personalCipher.id)).status, 404);
  await handleUpdateCipherCollections(
    req('/x', 'PUT', { collectionIds: [collectionId] }), env, owner.id, personalCipher.id
  );

  // Revoke hides everything; restore requires re-confirm.
  assert.equal(
    (await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}/revoke`, 'POST', {})).status,
    200
  );
  assert.equal((await handleGetCipher(req('/x', 'GET'), env, member.id, personalCipher.id)).status, 404);
  const restored = await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}/restore`, 'POST', {});
  assert.equal(restored.json.status, 1);
  assert.equal((await handleGetCipher(req('/x', 'GET'), env, member.id, personalCipher.id)).status, 404);
  await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}/confirm`, 'POST', { key: ENC });
  assert.equal((await handleGetCipher(req('/x', 'GET'), env, member.id, personalCipher.id)).status, 200);

  // GET /api/collections aggregates accessible collections.
  const allCollections = await orgCall(env, member, '/api/collections', 'GET');
  assert.deepEqual(allCollections.json.data.map((c: any) => c.id), [collectionId]);

  // Audit rows were written for organization operations.
  const auditCount = sqlite.prepare(
    "SELECT COUNT(*) AS n FROM audit_logs WHERE action LIKE 'organization.%' OR action LIKE 'collection.%'"
  ).get() as any;
  assert.ok(Number(auditCount.n) >= 8, `audit rows: ${auditCount.n}`);

  // Backup export carries organization tables and validates.
  const bundle = await buildBackupArchive(env, new Date(), { includeAttachments: false });
  assert.equal(bundle.manifest.tableCounts.organizations, 1);
  assert.equal(bundle.manifest.tableCounts.organization_users, 4);
  const parsed = parseBackupArchive(bundle.bytes, { allowExternalAttachmentBlobs: true });
  validateBackupPayloadContents(parsed.payload, parsed.files, { allowExternalAttachmentBlobs: true });

  // Owner deletes the organization (password verified); ciphers cascade away.
  assert.equal(
    (await orgCall(env, owner, `/api/organizations/${orgId}`, 'DELETE', { masterPasswordHash: 'wrong' })).status,
    400
  );
  assert.equal(
    (await orgCall(env, owner, `/api/organizations/${orgId}`, 'DELETE', { masterPasswordHash: 'owner-client-hash' })).status,
    204
  );
  assert.equal((await handleGetCipher(req('/x', 'GET'), env, owner.id, personalCipher.id)).status, 404);
  const remaining = sqlite.prepare('SELECT COUNT(*) AS n FROM organizations').get() as any;
  assert.equal(Number(remaining.n), 0);
});

test('migration: 0001 install upgrades in place, personal data intact, idempotent', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8'));
  const user = seedUser(sqlite, 'legacy', 'legacy@example.test');
  sqlite.prepare(
    `INSERT INTO ciphers(id, user_id, type, name, data, created_at, updated_at)
     VALUES('cipher-1', ?, 1, ?, '{"login":null}', ?, ?)`
  ).run(user.id, ENC, now, now);

  const db = makeDb(sqlite);
  await ensureStorageSchema(db);
  await ensureStorageSchema(db);

  const cipher = sqlite.prepare('SELECT organization_id FROM ciphers WHERE id = ?').get('cipher-1') as any;
  assert.equal(cipher.organization_id, null);
  for (const table of ['organizations', 'organization_users', 'collections', 'collection_users', 'collection_ciphers']) {
    const row = sqlite.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?"
    ).get(table) as any;
    assert.equal(row?.name, table);
  }
});

test('sync/profile: organization visibility, flags, cache invalidation (milestone 3)', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8'));
  sqlite.exec(readFileSync(new URL('../migrations/0002_organizations.sql', import.meta.url), 'utf8'));
  const env = { DB: makeDb(sqlite), JWT_SECRET: 'test-secret' } as unknown as Env;
  await ensureStorageSchema(env.DB);

  // In-memory Cache API stub so sync caching/invalidation is exercised.
  const cacheStore = new Map<string, Response>();
  const previousCaches = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', {
    configurable: true,
    value: {
      default: {
        match: async (request: Request) => cacheStore.get(request.url)?.clone() ?? null,
        put: async (request: Request, response: Response) => {
          cacheStore.set(request.url, response.clone());
        },
      },
    },
  });
  ctx.after(() => {
    if (previousCaches) Object.defineProperty(globalThis, 'caches', previousCaches);
    else Reflect.deleteProperty(globalThis, 'caches');
  });
  const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
  const sync = async (user: User) => {
    const response = await handleSync(req('/api/sync', 'GET'), env, user.id);
    assert.equal(response.status, 200);
    return response.json() as Promise<any>;
  };

  const owner = seedUser(sqlite, 'owner3', 'owner3@example.test');
  const member = seedUser(sqlite, 'member3', 'member3@example.test');
  const pending = seedUser(sqlite, 'pending3', 'pending3@example.test');
  const outsider = seedUser(sqlite, 'outsider3', 'outsider3@example.test');

  const created = await orgCall(env, owner, '/api/organizations', 'POST', {
    name: 'SyncOrg', billingEmail: 'owner3@example.test', key: ENC,
    keys: { publicKey: 'org-public-key', encryptedPrivateKey: ENC },
    collectionName: ENC,
  });
  const orgId = created.json.id as string;
  const ownerCollections = await orgCall(env, owner, `/api/organizations/${orgId}/collections`, 'GET');
  const collectionId = ownerCollections.json.data[0].id as string;
  const second = await orgCall(env, owner, `/api/organizations/${orgId}/collections`, 'POST', { name: ENC });
  const secondCollectionId = second.json.id as string;

  const orgCipher = await (await handleCreateCipher(req('/api/ciphers', 'POST', {
    type: 1, name: ENC, organizationId: orgId, collectionIds: [collectionId],
    login: { username: ENC, password: ENC },
  }), env, owner.id)).json() as any;
  const hiddenCipher = await (await handleCreateCipher(req('/api/ciphers', 'POST', {
    type: 1, name: ENC, organizationId: orgId, collectionIds: [secondCollectionId],
  }), env, owner.id)).json() as any;
  const memberPersonal = await (await handleCreateCipher(req('/api/ciphers', 'POST', {
    type: 1, name: ENC, login: { username: ENC },
  }), env, member.id)).json() as any;

  const invite = await orgCall(env, owner, `/api/organizations/${orgId}/users/invite`, 'POST', {
    emails: ['member3@example.test'], type: 2, accessAll: false,
    collections: [{ id: collectionId, readOnly: true, hidePasswords: true, manage: false }],
  });
  const memberOrgUserId = invite.json.data[0].id as string;
  await orgCall(env, owner, `/api/organizations/${orgId}/users/invite`, 'POST', {
    emails: ['pending3@example.test'], type: 2, accessAll: false,
    collections: [{ id: collectionId, readOnly: false, hidePasswords: false, manage: false }],
  });

  // Invited (unconfirmed): profile/sync omit the org entirely (bw CLI
  // decapsulates every profile organization key and crashes on null);
  // invite discovery goes through GET /api/organizations status/type.
  // Sync gives no collections and no organization ciphers; personal remains.
  let memberSync = await sync(member);
  assert.deepEqual(memberSync.profile.organizations, []);
  assert.deepEqual(memberSync.profile.organizationsNew, []);
  assert.deepEqual(memberSync.collections, []);
  assert.deepEqual(memberSync.ciphers.map((c: any) => c.id), [memberPersonal.id]);
  const invitedList = await orgCall(env, member, '/api/organizations', 'GET');
  assert.equal(invitedList.json.data.length, 1);
  assert.equal(invitedList.json.data[0].id, orgId);
  assert.equal(invitedList.json.data[0].status, 0);
  assert.equal(invitedList.json.data[0].type, 2);

  // Accepted but not confirmed: still omitted from profile/sync.
  await orgCall(env, member, `/api/organizations/${orgId}/accept`, 'POST', {});
  memberSync = await sync(member);
  assert.deepEqual(memberSync.profile.organizations, []);
  assert.deepEqual(memberSync.collections, []);
  assert.ok(!memberSync.ciphers.some((c: any) => c.id === orgCipher.id));
  const acceptedList = await orgCall(env, member, '/api/organizations', 'GET');
  assert.equal(acceptedList.json.data[0].status, 1);

  // Confirm bumps the member revision: the previously cached sync body
  // (same user) must not be served again.
  await sleep(5);
  await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}/confirm`, 'POST', { key: ENC });
  memberSync = await sync(member);
  assert.equal(memberSync.profile.organizations.length, 1);
  assert.equal(memberSync.profile.organizations[0].id, orgId);
  assert.equal(memberSync.profile.organizations[0].name, 'SyncOrg');
  assert.equal(memberSync.profile.organizations[0].status, 2);
  assert.equal(memberSync.profile.organizations[0].type, 2);
  assert.equal(memberSync.profile.organizations[0].enabled, true);
  assert.equal(memberSync.profile.organizations[0].key, ENC);
  assert.equal(memberSync.profile.organizations[0].useTotp, true);
  assert.equal(memberSync.profile.organizations[0].permissions.manageUsers, false);
  assert.deepEqual(memberSync.profile.organizationsNew, memberSync.profile.organizations);
  assert.equal(memberSync.profile.premiumFromOrganization, true);
  assert.equal(memberSync.collections.length, 1);
  assert.equal(memberSync.collections[0].id, collectionId);
  assert.equal(memberSync.collections[0].organizationId, orgId);
  assert.equal(memberSync.collections[0].readOnly, true);
  assert.equal(memberSync.collections[0].hidePasswords, true);
  assert.equal(memberSync.collections[0].manage, false);
  const syncedOrgCipher = memberSync.ciphers.find((c: any) => c.id === orgCipher.id);
  assert.ok(syncedOrgCipher, 'confirmed member sees org cipher in sync');
  assert.equal(syncedOrgCipher.organizationId, orgId);
  assert.deepEqual(syncedOrgCipher.collectionIds, [collectionId]);
  assert.equal(syncedOrgCipher.edit, false);
  assert.equal(syncedOrgCipher.viewPassword, false);
  assert.equal(syncedOrgCipher.permissions.delete, false);
  assert.equal(syncedOrgCipher.organizationUseTotp, true);
  // Cipher in a collection the member cannot access stays hidden.
  assert.ok(!memberSync.ciphers.some((c: any) => c.id === hiddenCipher.id));
  // Personal regression: own cipher still syncs as personal, editable.
  const syncedPersonal = memberSync.ciphers.find((c: any) => c.id === memberPersonal.id);
  assert.equal(syncedPersonal.organizationId, null);
  assert.equal(syncedPersonal.edit, true);
  assert.equal(syncedPersonal.viewPassword, true);
  assert.deepEqual(syncedPersonal.collectionIds, []);

  // Owner sync: full access, both collections, manage flags, admin perms.
  const ownerSync = await sync(owner);
  assert.equal(ownerSync.profile.organizations[0].type, 0);
  assert.equal(ownerSync.profile.organizations[0].status, 2);
  assert.equal(ownerSync.profile.organizations[0].key, ENC);
  assert.equal(ownerSync.profile.organizations[0].permissions.manageUsers, true);
  assert.equal(ownerSync.collections.length, 2);
  assert.ok(ownerSync.collections.every((c: any) => c.manage && !c.readOnly && !c.hidePasswords));
  const ownerOrgCipher = ownerSync.ciphers.find((c: any) => c.id === orgCipher.id);
  assert.equal(ownerOrgCipher.edit, true);
  assert.equal(ownerOrgCipher.viewPassword, true);
  assert.equal(ownerOrgCipher.permissions.delete, true);
  assert.ok(ownerSync.ciphers.some((c: any) => c.id === hiddenCipher.id));

  // Profile endpoint carries the same organizations payload.
  const profile = await (await handleGetProfile(req('/api/accounts/profile', 'GET'), env, owner.id)).json() as any;
  assert.equal(profile.organizations.length, 1);
  assert.equal(profile.organizations[0].object, 'profileOrganization');
  assert.deepEqual(profile.organizationsNew, profile.organizations);

  // Outsider and still-pending invitee see no organization data in sync.
  const outsiderSync = await sync(outsider);
  assert.deepEqual(outsiderSync.profile.organizations, []);
  assert.deepEqual(outsiderSync.collections, []);
  assert.deepEqual(outsiderSync.ciphers, []);
  const pendingSync = await sync(pending);
  assert.deepEqual(pendingSync.profile.organizations, []);
  assert.deepEqual(pendingSync.collections, []);
  assert.deepEqual(pendingSync.ciphers, []);

  // Granting writable access flips sync flags (revision bump invalidates).
  await sleep(5);
  await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}`, 'PUT', {
    type: 2, accessAll: false,
    collections: [{ id: collectionId, readOnly: false, hidePasswords: false, manage: false }],
  });
  memberSync = await sync(member);
  assert.equal(memberSync.collections[0].readOnly, false);
  assert.equal(memberSync.collections[0].hidePasswords, false);
  const writableCipher = memberSync.ciphers.find((c: any) => c.id === orgCipher.id);
  assert.equal(writableCipher.edit, true);
  assert.equal(writableCipher.viewPassword, true);
  assert.equal(writableCipher.permissions.delete, false);

  // Revoke removes the org from profile and all org data from sync.
  await sleep(5);
  await orgCall(env, owner, `/api/organizations/${orgId}/users/${memberOrgUserId}/revoke`, 'POST', {});
  memberSync = await sync(member);
  assert.deepEqual(memberSync.profile.organizations, []);
  assert.deepEqual(memberSync.collections, []);
  assert.deepEqual(memberSync.ciphers.map((c: any) => c.id), [memberPersonal.id]);
});
