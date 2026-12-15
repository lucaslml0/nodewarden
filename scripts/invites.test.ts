import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';

import { handleRegister } from '../src/handlers/accounts';
import {
  handleAdminCreateInvite,
  handleAdminListInvites,
  handleAdminRevokeInvite,
} from '../src/handlers/admin';
import { AuthService } from '../src/services/auth';
import { ensureStorageSchema } from '../src/services/storage-schema';
import type { Env, User } from '../src/types';

// Minimal D1 shim over node:sqlite (same shape as organizations.test.ts).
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
const future = new Date(Date.now() + 7 * 24 * 3600_000).toISOString();

function req(path: string, method: string, body?: unknown): Request {
  return new Request(`http://localhost${path}`, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function jsonOf(response: Response): Promise<{ status: number; json: any }> {
  const text = await response.text();
  return { status: response.status, json: text ? JSON.parse(text) : null };
}

function registerBody(email: string, inviteCode: string) {
  return {
    email,
    name: email,
    masterPasswordHash: 'client-hash',
    key: ENC,
    keys: { publicKey: 'fake-public-key', encryptedPrivateKey: ENC },
    inviteCode,
  };
}

test('invites: multi-use cap, deduction, exhaustion, unlimited, revoke, legacy migration', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8'));
  sqlite.exec(readFileSync(new URL('../migrations/0002_organizations.sql', import.meta.url), 'utf8'));
  const env = { DB: makeDb(sqlite), JWT_SECRET: 'test-secret-at-least-32-characters-long' } as unknown as Env;

  // Seed an admin plus legacy (pre-0003) invite rows, then run the runtime
  // schema bootstrap, which must backfill max_uses/used_count.
  const adminHash = await new AuthService(env).hashPasswordServer('admin-client-hash');
  sqlite.prepare(
    `INSERT INTO users(id, email, name, master_password_hash, key, private_key, public_key,
       kdf_type, kdf_iterations, security_stamp, role, status, created_at, updated_at)
     VALUES('admin', 'admin@example.test', 'admin', ?, ?, ?, 'fake-public-key', 0, 600000, 'stamp', 'admin', 'active', ?, ?)`
  ).run(adminHash, ENC, ENC, now, now);
  const insertLegacy = sqlite.prepare(
    'INSERT INTO invites(code, created_by, used_by, expires_at, status, created_at, updated_at) VALUES(?, ?, NULL, ?, ?, ?, ?)'
  );
  insertLegacy.run('legacy-active', 'admin', future, 'active', now, now);
  insertLegacy.run('legacy-used', 'admin', future, 'used', now, now);
  insertLegacy.run('legacy-revoked', 'admin', future, 'revoked', now, now);

  await ensureStorageSchema(env.DB);
  // Idempotent rerun must not reset counts.
  await ensureStorageSchema(env.DB);

  const admin = { id: 'admin', email: 'admin@example.test', role: 'admin', status: 'active', masterPasswordHash: adminHash } as User;
  const list = await jsonOf(await handleAdminListInvites(req('/api/admin/invites?includeInactive=true', 'GET'), env, admin));
  assert.equal(list.status, 200);
  const byCode = new Map(list.json.data.map((invite: any) => [invite.code, invite]));
  assert.deepEqual(
    (({ maxUses, usedCount, remainingUses, status }: any) => ({ maxUses, usedCount, remainingUses, status }))(byCode.get('legacy-active')),
    { maxUses: 10, usedCount: 0, remainingUses: 10, status: 'active' }
  );
  assert.deepEqual(
    (({ maxUses, usedCount, remainingUses, status }: any) => ({ maxUses, usedCount, remainingUses, status }))(byCode.get('legacy-used')),
    { maxUses: 1, usedCount: 1, remainingUses: 0, status: 'used' }
  );
  assert.equal(byCode.get('legacy-revoked').remainingUses, 0);

  // Legacy active code still registers; legacy used/revoked codes do not.
  assert.equal((await jsonOf(await handleRegister(req('/api/accounts/register', 'POST', registerBody('legacy1@example.test', 'legacy-active')), env))).status, 200);
  assert.equal((await jsonOf(await handleRegister(req('/api/accounts/register', 'POST', registerBody('legacy2@example.test', 'legacy-used')), env))).status, 403);
  assert.equal((await jsonOf(await handleRegister(req('/api/accounts/register', 'POST', registerBody('legacy3@example.test', 'legacy-revoked')), env))).status, 403);

  // Create a 2-use invite: same code registers two accounts, third is refused.
  const created = await jsonOf(await handleAdminCreateInvite(
    req('/api/admin/invites', 'POST', { expiresInHours: 168, maxUses: 2, masterPasswordHash: 'admin-client-hash' }), env, admin
  ));
  assert.equal(created.status, 201);
  assert.equal(created.json.maxUses, 2);
  assert.equal(created.json.usedCount, 0);
  assert.equal(created.json.remainingUses, 2);
  const code = created.json.code as string;

  assert.equal((await jsonOf(await handleRegister(req('/api/accounts/register', 'POST', registerBody('one@example.test', code)), env))).status, 200);
  let row: any = sqlite.prepare('SELECT status, used_count, max_uses FROM invites WHERE code = ?').get(code);
  assert.deepEqual({ ...row }, { status: 'active', used_count: 1, max_uses: 2 });

  assert.equal((await jsonOf(await handleRegister(req('/api/accounts/register', 'POST', registerBody('two@example.test', code)), env))).status, 200);
  row = sqlite.prepare('SELECT status, used_count, max_uses FROM invites WHERE code = ?').get(code);
  assert.deepEqual({ ...row }, { status: 'used', used_count: 2, max_uses: 2 });

  assert.equal((await jsonOf(await handleRegister(req('/api/accounts/register', 'POST', registerBody('three@example.test', code)), env))).status, 403);
  row = sqlite.prepare('SELECT used_count FROM invites WHERE code = ?').get(code);
  assert.equal(row.used_count, 2);

  // Duplicate-email registration failure gives the use back.
  const dup = await jsonOf(await handleAdminCreateInvite(
    req('/api/admin/invites', 'POST', { maxUses: 1, masterPasswordHash: 'admin-client-hash' }), env, admin
  ));
  assert.equal((await jsonOf(await handleRegister(req('/api/accounts/register', 'POST', registerBody('one@example.test', dup.json.code)), env))).status, 409);
  row = sqlite.prepare('SELECT status, used_count FROM invites WHERE code = ?').get(dup.json.code);
  assert.deepEqual({ ...row }, { status: 'active', used_count: 0 });

  // Default cap is 10; maxUses null means unlimited and stays active.
  const defaulted = await jsonOf(await handleAdminCreateInvite(
    req('/api/admin/invites', 'POST', { masterPasswordHash: 'admin-client-hash' }), env, admin
  ));
  assert.equal(defaulted.json.maxUses, 10);
  const unlimited = await jsonOf(await handleAdminCreateInvite(
    req('/api/admin/invites', 'POST', { maxUses: null, masterPasswordHash: 'admin-client-hash' }), env, admin
  ));
  assert.equal(unlimited.json.maxUses, null);
  assert.equal(unlimited.json.remainingUses, null);
  for (const email of ['u1@example.test', 'u2@example.test', 'u3@example.test']) {
    assert.equal((await jsonOf(await handleRegister(req('/api/accounts/register', 'POST', registerBody(email, unlimited.json.code)), env))).status, 200);
  }
  row = sqlite.prepare('SELECT status, used_count, max_uses FROM invites WHERE code = ?').get(unlimited.json.code);
  assert.deepEqual({ ...row }, { status: 'active', used_count: 3, max_uses: null });

  // Invalid maxUses is rejected; revoke stops an active code immediately.
  assert.equal((await jsonOf(await handleAdminCreateInvite(
    req('/api/admin/invites', 'POST', { maxUses: -1, masterPasswordHash: 'admin-client-hash' }), env, admin
  ))).status, 400);
  const revoked = await jsonOf(await handleAdminRevokeInvite(
    req(`/api/admin/invites/${defaulted.json.code}/revoke`, 'POST', { masterPasswordHash: 'admin-client-hash' }), env, admin, defaulted.json.code
  ));
  assert.equal(revoked.status, 200);
  assert.equal(revoked.json.status, 'revoked');
  assert.equal((await jsonOf(await handleRegister(req('/api/accounts/register', 'POST', registerBody('revoked@example.test', defaulted.json.code)), env))).status, 403);
});
