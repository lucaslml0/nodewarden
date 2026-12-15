import { t } from '../i18n';
import type { OrganizationKeyParts } from '../organization-crypto';
import type { Cipher, ListResponse } from '../types';
import { createApiError, parseErrorMessage, parseJson, type AuthedFetch } from './shared';
import { buildCipherPayloadForOrganization } from './vault';

// Organizations / roles API client (milestone 4, Web Vault). Routes and field
// names mirror src/handlers/organizations.ts; cipher sharing mirrors
// handleShareCipher in src/handlers/ciphers.ts. The server only stores
// ciphertext for key material and collection names.

export interface OrganizationSummary {
  id: string;
  name: string;
  billingEmail?: string | null;
  /** Own membership status/type; present on list responses (invite discovery). */
  status?: number;
  type?: number;
}

export interface CollectionAccessInput {
  id: string;
  readOnly: boolean;
  hidePasswords: boolean;
  manage: boolean;
}

export interface OrganizationMember {
  id: string;
  userId: string | null;
  name: string | null;
  email: string;
  /** OrganizationUserType: Owner=0, Admin=1, User=2, Manager=3 */
  type: number;
  /** OrganizationUserStatus: Invited=0, Accepted=1, Confirmed=2, Revoked=-1 */
  status: number;
  accessAll: boolean;
  collections: CollectionAccessInput[];
}

export interface OrganizationCollection {
  id: string;
  organizationId: string;
  /** Encrypted (organization key) collection name. */
  name: string;
  externalId: string | null;
  readOnly: boolean;
  hidePasswords: boolean;
  manage: boolean;
  /** Decrypted name, filled in by the caller once the org key is unwrapped. */
  decName?: string;
}

export interface OrganizationCollectionDetails extends OrganizationCollection {
  users: CollectionAccessInput[];
}

function readProp<T>(source: Record<string, any>, camel: string, pascal: string, fallback: T): T {
  return (source[camel] ?? source[pascal] ?? fallback) as T;
}

function normalizeSummary(raw: Record<string, any>): OrganizationSummary {
  const status = readProp<number | null>(raw, 'status', 'Status', null);
  const type = readProp<number | null>(raw, 'type', 'Type', null);
  return {
    id: String(readProp(raw, 'id', 'Id', '')),
    name: String(readProp(raw, 'name', 'Name', '')),
    billingEmail: readProp<string | null>(raw, 'billingEmail', 'BillingEmail', null),
    ...(status == null ? {} : { status: Number(status) }),
    ...(type == null ? {} : { type: Number(type) }),
  };
}

function normalizeCollectionAccess(raw: any): CollectionAccessInput {
  const source = (raw || {}) as Record<string, any>;
  return {
    id: String(readProp(source, 'id', 'Id', '')),
    readOnly: !!readProp(source, 'readOnly', 'ReadOnly', false),
    hidePasswords: !!readProp(source, 'hidePasswords', 'HidePasswords', false),
    manage: !!readProp(source, 'manage', 'Manage', false),
  };
}

function normalizeMember(raw: Record<string, any>): OrganizationMember {
  const collections = readProp<any[]>(raw, 'collections', 'Collections', []);
  return {
    id: String(readProp(raw, 'id', 'Id', '')),
    userId: readProp<string | null>(raw, 'userId', 'UserId', null),
    name: readProp<string | null>(raw, 'name', 'Name', null),
    email: String(readProp(raw, 'email', 'Email', '')),
    type: Number(readProp(raw, 'type', 'Type', 2)),
    status: Number(readProp(raw, 'status', 'Status', 0)),
    accessAll: !!readProp(raw, 'accessAll', 'AccessAll', false),
    collections: Array.isArray(collections) ? collections.map(normalizeCollectionAccess) : [],
  };
}

function normalizeCollection(raw: Record<string, any>): OrganizationCollection {
  return {
    id: String(readProp(raw, 'id', 'Id', '')),
    organizationId: String(readProp(raw, 'organizationId', 'OrganizationId', '')),
    name: String(readProp(raw, 'name', 'Name', '')),
    externalId: readProp<string | null>(raw, 'externalId', 'ExternalId', null),
    readOnly: !!readProp(raw, 'readOnly', 'ReadOnly', false),
    hidePasswords: !!readProp(raw, 'hidePasswords', 'HidePasswords', false),
    manage: !!readProp(raw, 'manage', 'Manage', false),
  };
}

async function throwIfFailed(resp: Response): Promise<void> {
  if (!resp.ok) {
    throw createApiError(await parseErrorMessage(resp, t('txt_org_load_failed')), resp.status);
  }
}

function jsonInit(method: string, body: unknown): RequestInit {
  return {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  };
}

function orgPath(organizationId: string, sub = ''): string {
  return `/api/organizations/${encodeURIComponent(organizationId)}${sub}`;
}

async function listFrom<T>(
  authedFetch: AuthedFetch,
  path: string,
  normalize: (raw: Record<string, any>) => T
): Promise<T[]> {
  const resp = await authedFetch(path);
  await throwIfFailed(resp);
  const body = await parseJson<ListResponse<Record<string, any>> & { Data?: Record<string, any>[] }>(resp);
  return (body?.data || body?.Data || []).map(normalize);
}

async function oneFrom<T>(
  resp: Response,
  normalize: (raw: Record<string, any>) => T
): Promise<T> {
  await throwIfFailed(resp);
  const body = await parseJson<Record<string, any>>(resp);
  if (!body) throw createApiError(t('txt_org_load_failed'), resp.status);
  return normalize(body);
}

// --- Organizations ---

export async function listOrganizations(authedFetch: AuthedFetch): Promise<OrganizationSummary[]> {
  return listFrom(authedFetch, '/api/organizations', normalizeSummary);
}

export async function createOrganization(
  authedFetch: AuthedFetch,
  input: {
    name: string;
    billingEmail?: string;
    /** Organization key wrapped with the owner's public key (`4.<b64>`). */
    key: string;
    keys: { publicKey: string; encryptedPrivateKey: string };
    /** Encrypted default collection name. */
    collectionName: string;
  }
): Promise<OrganizationSummary> {
  const resp = await authedFetch('/api/organizations', jsonInit('POST', input));
  return oneFrom(resp, normalizeSummary);
}

export async function updateOrganization(
  authedFetch: AuthedFetch,
  organizationId: string,
  input: { name: string; billingEmail?: string | null }
): Promise<OrganizationSummary> {
  const resp = await authedFetch(orgPath(organizationId), jsonInit('PUT', input));
  return oneFrom(resp, normalizeSummary);
}

export async function deleteOrganization(
  authedFetch: AuthedFetch,
  organizationId: string,
  masterPasswordHash: string
): Promise<void> {
  const resp = await authedFetch(orgPath(organizationId), jsonInit('DELETE', { masterPasswordHash }));
  await throwIfFailed(resp);
}

export async function acceptOrganization(
  authedFetch: AuthedFetch,
  organizationId: string
): Promise<OrganizationMember> {
  const resp = await authedFetch(orgPath(organizationId, '/accept'), { method: 'POST' });
  return oneFrom(resp, normalizeMember);
}

// --- Members ---

export async function listOrganizationMembers(
  authedFetch: AuthedFetch,
  organizationId: string
): Promise<OrganizationMember[]> {
  return listFrom(authedFetch, orgPath(organizationId, '/users'), normalizeMember);
}

export async function inviteOrganizationMembers(
  authedFetch: AuthedFetch,
  organizationId: string,
  input: {
    emails: string[];
    type: number;
    accessAll: boolean;
    collections: CollectionAccessInput[];
  }
): Promise<OrganizationMember[]> {
  const resp = await authedFetch(orgPath(organizationId, '/users/invite'), jsonInit('POST', input));
  await throwIfFailed(resp);
  const body = await parseJson<ListResponse<Record<string, any>> & { Data?: Record<string, any>[] }>(resp);
  return (body?.data || body?.Data || []).map(normalizeMember);
}

export async function updateOrganizationMember(
  authedFetch: AuthedFetch,
  organizationId: string,
  orgUserId: string,
  input: {
    type: number;
    accessAll: boolean;
    collections: CollectionAccessInput[];
  }
): Promise<OrganizationMember> {
  const resp = await authedFetch(
    orgPath(organizationId, `/users/${encodeURIComponent(orgUserId)}`),
    jsonInit('PUT', input)
  );
  return oneFrom(resp, normalizeMember);
}

export async function deleteOrganizationMember(
  authedFetch: AuthedFetch,
  organizationId: string,
  orgUserId: string
): Promise<void> {
  const resp = await authedFetch(orgPath(organizationId, `/users/${encodeURIComponent(orgUserId)}`), {
    method: 'DELETE',
  });
  await throwIfFailed(resp);
}

export async function confirmOrganizationMember(
  authedFetch: AuthedFetch,
  organizationId: string,
  orgUserId: string,
  /** Organization key wrapped with the member's public key (`4.<b64>`). */
  key: string
): Promise<OrganizationMember> {
  const resp = await authedFetch(
    orgPath(organizationId, `/users/${encodeURIComponent(orgUserId)}/confirm`),
    jsonInit('POST', { key })
  );
  return oneFrom(resp, normalizeMember);
}

export async function getOrganizationMemberPublicKey(
  authedFetch: AuthedFetch,
  organizationId: string,
  orgUserId: string
): Promise<string> {
  const resp = await authedFetch(
    orgPath(organizationId, `/users/${encodeURIComponent(orgUserId)}/public-key`)
  );
  await throwIfFailed(resp);
  const body = await parseJson<Record<string, any>>(resp);
  const publicKey = String(readProp(body || {}, 'publicKey', 'PublicKey', ''));
  if (!publicKey) throw createApiError(t('txt_org_load_failed'), resp.status);
  return publicKey;
}

export async function revokeOrganizationMember(
  authedFetch: AuthedFetch,
  organizationId: string,
  orgUserId: string
): Promise<OrganizationMember> {
  const resp = await authedFetch(orgPath(organizationId, `/users/${encodeURIComponent(orgUserId)}/revoke`), {
    method: 'POST',
  });
  return oneFrom(resp, normalizeMember);
}

export async function restoreOrganizationMember(
  authedFetch: AuthedFetch,
  organizationId: string,
  orgUserId: string
): Promise<OrganizationMember> {
  const resp = await authedFetch(orgPath(organizationId, `/users/${encodeURIComponent(orgUserId)}/restore`), {
    method: 'POST',
  });
  return oneFrom(resp, normalizeMember);
}

// --- Collections ---

export async function listOrganizationCollections(
  authedFetch: AuthedFetch,
  organizationId: string
): Promise<OrganizationCollection[]> {
  return listFrom(authedFetch, orgPath(organizationId, '/collections'), normalizeCollection);
}

export async function createOrganizationCollection(
  authedFetch: AuthedFetch,
  organizationId: string,
  input: {
    /** Encrypted (organization key) collection name. */
    name: string;
    users?: CollectionAccessInput[];
  }
): Promise<OrganizationCollection> {
  const resp = await authedFetch(orgPath(organizationId, '/collections'), jsonInit('POST', input));
  return oneFrom(resp, normalizeCollection);
}

export async function getOrganizationCollectionDetails(
  authedFetch: AuthedFetch,
  organizationId: string,
  collectionId: string
): Promise<OrganizationCollectionDetails> {
  const resp = await authedFetch(
    orgPath(organizationId, `/collections/${encodeURIComponent(collectionId)}/details`)
  );
  await throwIfFailed(resp);
  const body = await parseJson<Record<string, any>>(resp);
  if (!body) throw createApiError(t('txt_org_load_failed'), resp.status);
  const users = readProp<any[]>(body, 'users', 'Users', []);
  return {
    ...normalizeCollection(body),
    users: Array.isArray(users) ? users.map(normalizeCollectionAccess) : [],
  };
}

export async function updateOrganizationCollection(
  authedFetch: AuthedFetch,
  organizationId: string,
  collectionId: string,
  input: {
    /** Encrypted (organization key) collection name; omit to keep the current name. */
    name?: string;
    /** Full member-access replacement; omit to keep current assignments. */
    users?: CollectionAccessInput[];
  }
): Promise<OrganizationCollection> {
  const resp = await authedFetch(
    orgPath(organizationId, `/collections/${encodeURIComponent(collectionId)}`),
    jsonInit('PUT', input)
  );
  return oneFrom(resp, normalizeCollection);
}

export async function deleteOrganizationCollection(
  authedFetch: AuthedFetch,
  organizationId: string,
  collectionId: string
): Promise<void> {
  const resp = await authedFetch(
    orgPath(organizationId, `/collections/${encodeURIComponent(collectionId)}`),
    { method: 'DELETE' }
  );
  await throwIfFailed(resp);
}

// --- Cipher sharing ---

/**
 * Move a personal cipher into an organization: re-encrypt its fields with the
 * organization key and PUT /api/ciphers/{id}/share with the target
 * collections. The cipher must be decrypted (dec* fields populated).
 */
export async function shareCipherToOrganization(
  authedFetch: AuthedFetch,
  cipher: Cipher,
  organizationId: string,
  collectionIds: string[],
  orgKey: OrganizationKeyParts
): Promise<Cipher> {
  if (Array.isArray(cipher.attachments) && cipher.attachments.length > 0) {
    // Attachment keys stay wrapped for the personal vault; sharing would
    // strand them, so refuse until attachment re-encryption exists.
    throw createApiError(t('txt_org_attachment_unsupported'), 400);
  }
  const payload = await buildCipherPayloadForOrganization(cipher, orgKey);
  const resp = await authedFetch(`/api/ciphers/${encodeURIComponent(cipher.id)}/share`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      collectionIds,
      cipher: { ...payload, organizationId },
    }),
  });
  await throwIfFailed(resp);
  const body = await parseJson<Cipher>(resp);
  if (!body?.id) throw createApiError(t('txt_org_load_failed'), resp.status);
  return body;
}

/**
 * Copy a personal cipher into an organization as a NEW item: re-encrypt its
 * fields with the organization key and POST /api/ciphers with the target
 * organization/collections. Unlike shareCipherToOrganization the original
 * personal item is left untouched. The cipher must be decrypted (dec*
 * fields populated). Passkeys cannot be re-encrypted (their fields stay
 * wrapped for the personal vault and are never decrypted in the web app),
 * so they are dropped from the copy; callers should warn the user.
 */
export async function copyCipherToOrganization(
  authedFetch: AuthedFetch,
  cipher: Cipher,
  organizationId: string,
  collectionIds: string[],
  orgKey: OrganizationKeyParts
): Promise<Cipher> {
  if (cipher.organizationId) {
    throw createApiError(t('txt_org_copy_already_organization'), 400);
  }
  if (Array.isArray(cipher.attachments) && cipher.attachments.length > 0) {
    // Same limitation as sharing: attachment keys stay wrapped for the
    // personal vault, so refuse instead of stranding them.
    throw createApiError(t('txt_org_attachment_unsupported'), 400);
  }
  const payload = await buildCipherPayloadForOrganization(cipher, orgKey);
  delete payload.id;
  const login = payload.login as Record<string, unknown> | null;
  if (login && typeof login === 'object') {
    login.fido2Credentials = null;
  }
  const resp = await authedFetch('/api/ciphers', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...payload, organizationId, collectionIds }),
  });
  await throwIfFailed(resp);
  const body = await parseJson<Cipher>(resp);
  if (!body?.id) throw createApiError(t('txt_org_load_failed'), resp.status);
  return body;
}
