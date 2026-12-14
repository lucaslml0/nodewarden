import type { Collection, Env, Organization, User } from '../types';
import { OrganizationUserStatus, OrganizationUserType } from '../types';
import { StorageService } from '../services/storage';
import { AuthService } from '../services/auth';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import {
  isConfirmed,
  isOwnerOrAdmin,
  listAccessibleCollections,
} from '../services/organization-access';
import type { OrganizationUserWithName } from '../services/storage-organization-repo';
import { notifyUserVaultSync } from '../durable/notifications-hub';
import { readActingDeviceIdentifier } from '../utils/device';
import { errorResponse, jsonResponse } from '../utils/response';
import { generateUUID } from '../utils/uuid';
import { deleteAllAttachmentsForCiphers } from './attachments';

// Organizations / roles API (T20261214-016 milestone 2, design §3/§4).
// The server only stores ciphertext: organization key material arrives as
// EncStrings from the client and is never parsed beyond a format sanity
// check. No mail channel exists, so invites are accepted by the invited
// account after login instead of via an emailed token (documented偏差).

function isValidEncString(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  const dot = trimmed.indexOf('.');
  if (dot <= 0) return false;
  const type = Number(trimmed.slice(0, dot));
  if (!Number.isInteger(type) || type < 0) return false;
  const parts = trimmed.slice(dot + 1).split('|');
  return parts.length >= 1 && parts.every((part) => part.length > 0);
}

function normalizeEmail(value: unknown): string {
  return String(value || '').trim().toLowerCase();
}

function defaultPermissions(member: OrganizationUserWithName): Record<string, boolean> {
  const admin = isOwnerOrAdmin(member);
  return {
    accessEventLogs: admin,
    accessImportExport: admin,
    accessReports: admin,
    createNewCollections: admin,
    editAnyCollection: admin,
    deleteAnyCollection: admin,
    editAssignedCollections: admin,
    deleteAssignedCollections: admin,
    manageCiphers: admin,
    manageGroups: admin,
    managePolicies: admin,
    manageSso: admin,
    manageUsers: admin,
    manageResetPassword: admin,
    manageScim: admin,
  };
}

export function organizationToResponse(org: Organization): Record<string, unknown> {
  return {
    id: org.id,
    name: org.name,
    billingEmail: org.billingEmail,
    enabled: true,
    useTotp: true,
    use2fa: true,
    useApi: true,
    useDirectory: false,
    useEvents: false,
    useGroups: false,
    usePolicies: false,
    useSso: false,
    useOrganizationDomains: false,
    useScim: false,
    useCustomPermissions: false,
    useResetPassword: false,
    useSecretsManager: false,
    usePasswordManager: true,
    selfHost: true,
    seats: null,
    maxCollections: null,
    maxStorageGb: null,
    planType: 0,
    object: 'organization',
  };
}

async function memberCollections(
  storage: StorageService,
  member: OrganizationUserWithName
): Promise<Array<Record<string, unknown>>> {
  const accesses = await storage.listCollectionAccessForMember(member.id);
  return accesses.map((access) => ({
    id: access.collectionId,
    readOnly: access.readOnly,
    hidePasswords: access.hidePasswords,
    manage: access.manage,
  }));
}

async function memberToResponse(
  storage: StorageService,
  member: OrganizationUserWithName
): Promise<Record<string, unknown>> {
  return {
    id: member.id,
    userId: member.userId,
    name: member.userName,
    email: member.email,
    type: member.type,
    status: member.status,
    accessAll: member.accessAll,
    collections: await memberCollections(storage, member),
    permissions: defaultPermissions(member),
    resetPasswordEnrolled: false,
    object: 'organizationUserDetails',
  };
}

function collectionToResponse(
  collection: Collection,
  access?: { readOnly: boolean; hidePasswords: boolean; manage: boolean }
): Record<string, unknown> {
  return {
    id: collection.id,
    organizationId: collection.organizationId,
    name: collection.name,
    externalId: collection.externalId,
    readOnly: access?.readOnly ?? false,
    hidePasswords: access?.hidePasswords ?? false,
    manage: access?.manage ?? false,
    object: 'collectionDetails',
  };
}

async function readJsonBody(request: Request): Promise<any | null> {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function writeOrgAudit(
  storage: StorageService,
  request: Request,
  userId: string,
  action: string,
  targetType: string,
  targetId: string,
  metadata: Record<string, unknown> = {}
): Promise<void> {
  await writeAuditEvent(storage, {
    actorUserId: userId,
    action,
    category: action.includes('delete') || action.includes('revoke') ? 'security' : 'data',
    level: action.includes('delete') || action.includes('revoke') ? 'security' : 'info',
    targetType,
    targetId,
    metadata: { ...metadata, ...auditRequestMetadata(request) },
  });
}

async function bumpOrgRevisions(
  request: Request,
  env: Env,
  storage: StorageService,
  organizationId: string,
  extraUserIds: string[] = []
): Promise<void> {
  const memberIds = await storage.listConfirmedMemberUserIds(organizationId);
  const userIds = Array.from(new Set([...memberIds, ...extraUserIds].filter(Boolean)));
  await storage.bumpRevisions(userIds);
  const revisionDate = new Date().toISOString();
  for (const userId of userIds) {
    notifyUserVaultSync(env, userId, revisionDate, readActingDeviceIdentifier(request));
  }
}

interface OrgContext {
  storage: StorageService;
  org: Organization;
  member: OrganizationUserWithName | null;
}

async function loadOrgContext(
  env: Env,
  organizationId: string,
  userId: string
): Promise<OrgContext | null> {
  const storage = new StorageService(env.DB);
  const org = await storage.getOrganization(organizationId);
  if (!org) return null;
  const member = await storage.getMembership(organizationId, userId);
  return { storage, org, member };
}

function requireConfirmed(ctx: OrgContext): Response | null {
  if (!isConfirmed(ctx.member)) return errorResponse('Organization not found', 404);
  return null;
}

function requireAdmin(ctx: OrgContext): Response | null {
  const denied = requireConfirmed(ctx);
  if (denied) return denied;
  if (!isOwnerOrAdmin(ctx.member!)) return errorResponse('Forbidden', 403);
  return null;
}

function parseCollectionAccessInput(
  value: unknown
): Array<{ id: string; readOnly: boolean; hidePasswords: boolean; manage: boolean }> | null {
  if (value === undefined) return null;
  if (!Array.isArray(value)) return null;
  const out: Array<{ id: string; readOnly: boolean; hidePasswords: boolean; manage: boolean }> = [];
  for (const entry of value) {
    if (!entry || typeof entry !== 'object') continue;
    const id = String((entry as any).id || '').trim();
    if (!id) continue;
    out.push({
      id,
      readOnly: !!(entry as any).readOnly,
      hidePasswords: !!(entry as any).hidePasswords,
      manage: !!(entry as any).manage,
    });
  }
  return out;
}

async function applyMemberCollections(
  storage: StorageService,
  organizationId: string,
  memberId: string,
  input: Array<{ id: string; readOnly: boolean; hidePasswords: boolean; manage: boolean }>
): Promise<string | null> {
  const known = new Set((await storage.listCollections(organizationId)).map((c) => c.id));
  for (const entry of input) {
    if (!known.has(entry.id)) return 'Collection not found';
  }
  await storage.replaceMemberCollectionAccess(
    memberId,
    input.map((entry) => ({
      collectionId: entry.id,
      organizationUserId: memberId,
      readOnly: entry.readOnly,
      hidePasswords: entry.hidePasswords,
      manage: entry.manage,
    }))
  );
  return null;
}

async function countOwners(storage: StorageService, organizationId: string): Promise<number> {
  const members = await storage.listOrganizationUsers(organizationId);
  return members.filter(
    (m) => m.type === OrganizationUserType.Owner && m.status === OrganizationUserStatus.Confirmed
  ).length;
}

// --- Organizations ---

async function handleCreateOrganization(
  request: Request,
  env: Env,
  userId: string,
  currentUser: User
): Promise<Response> {
  const storage = new StorageService(env.DB);
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid JSON', 400);
  const name = String(body.name || '').trim();
  if (!name) return errorResponse('Name is required', 400);
  const key = body.key;
  if (!isValidEncString(key)) {
    return errorResponse('Organization key (encrypted with your public key) is required', 400);
  }
  const publicKey = body.keys?.publicKey ?? body.publicKey ?? null;
  const encryptedPrivateKey = body.keys?.encryptedPrivateKey ?? body.encryptedPrivateKey ?? null;
  if (encryptedPrivateKey != null && !isValidEncString(encryptedPrivateKey)) {
    return errorResponse('Encrypted organization private key is invalid', 400);
  }

  const collectionName = body.collectionName;
  if (collectionName != null && String(collectionName).trim() && !isValidEncString(collectionName)) {
    return errorResponse('Collection name must be an encrypted string', 400);
  }

  const now = new Date().toISOString();
  const org: Organization = {
    id: generateUUID(),
    name,
    billingEmail: body.billingEmail ? normalizeEmail(body.billingEmail) : currentUser.email,
    publicKey: publicKey ? String(publicKey) : null,
    privateKey: encryptedPrivateKey ? String(encryptedPrivateKey).trim() : null,
    createdAt: now,
    updatedAt: now,
  };
  await storage.createOrganization(org);
  const owner: OrganizationUserWithName = {
    id: generateUUID(),
    organizationId: org.id,
    userId,
    email: normalizeEmail(currentUser.email),
    type: OrganizationUserType.Owner,
    status: OrganizationUserStatus.Confirmed,
    key: String(key).trim(),
    accessAll: true,
    permissions: null,
    createdAt: now,
    updatedAt: now,
    userName: currentUser.name,
  };
  await storage.createOrganizationUser(owner);

  if (collectionName != null && String(collectionName).trim()) {
    await storage.createCollection({
      id: generateUUID(),
      organizationId: org.id,
      name: String(collectionName).trim(),
      externalId: null,
      createdAt: now,
      updatedAt: now,
    });
  }

  await writeOrgAudit(storage, request, userId, 'organization.create', 'organization', org.id);
  await bumpOrgRevisions(request, env, storage, org.id, [userId]);
  return jsonResponse(organizationToResponse(org));
}

async function handleListOrganizations(env: Env, userId: string, currentUser: User): Promise<Response> {
  const storage = new StorageService(env.DB);
  const memberships = await storage.listMembershipsForUser(userId, currentUser.email);
  const data = memberships
    .filter(({ member }) => member.status !== OrganizationUserStatus.Revoked)
    .map(({ organization }) => organizationToResponse(organization));
  return jsonResponse({ data, object: 'list', continuationToken: null });
}

async function handleGetOrganization(env: Env, userId: string, organizationId: string): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx || !ctx.member || ctx.member.status === OrganizationUserStatus.Revoked) {
    return errorResponse('Organization not found', 404);
  }
  return jsonResponse(organizationToResponse(ctx.org));
}

async function handleUpdateOrganization(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid JSON', 400);
  if (body.name != null) {
    const name = String(body.name).trim();
    if (!name) return errorResponse('Name is required', 400);
    ctx.org.name = name;
  }
  if (body.billingEmail !== undefined) {
    ctx.org.billingEmail = body.billingEmail ? normalizeEmail(body.billingEmail) : null;
  }
  ctx.org.updatedAt = new Date().toISOString();
  await ctx.storage.updateOrganization(ctx.org);
  await writeOrgAudit(ctx.storage, request, userId, 'organization.update', 'organization', ctx.org.id);
  await bumpOrgRevisions(request, env, ctx.storage, ctx.org.id, [userId]);
  return jsonResponse(organizationToResponse(ctx.org));
}

async function handleDeleteOrganization(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireConfirmed(ctx);
  if (denied) return denied;
  if (ctx.member!.type !== OrganizationUserType.Owner) {
    return errorResponse('Only the organization owner can delete the organization', 403);
  }
  const body = await readJsonBody(request);
  const masterPasswordHash = String(body?.masterPasswordHash || body?.MasterPasswordHash || '').trim();
  if (!masterPasswordHash) return errorResponse('masterPasswordHash is required', 400);
  const actor = await ctx.storage.getUserById(userId);
  if (!actor) return errorResponse('User not found', 404);
  const auth = new AuthService(env);
  if (!(await auth.verifyPassword(masterPasswordHash, actor.masterPasswordHash, actor.email))) {
    return errorResponse('Invalid master password', 400);
  }

  const memberIds = await ctx.storage.listConfirmedMemberUserIds(organizationId);
  const cipherIds = await ctx.storage.listOrganizationCipherIds(organizationId);
  await deleteAllAttachmentsForCiphers(env, cipherIds);
  await ctx.storage.deleteOrganizationCiphers(organizationId);
  await ctx.storage.deleteOrganizationRow(organizationId);
  await writeOrgAudit(ctx.storage, request, userId, 'organization.delete', 'organization', organizationId, {
    count: cipherIds.length,
  });
  await ctx.storage.bumpRevisions([...memberIds, userId]);
  return new Response(null, { status: 204 });
}

// --- Members ---

async function handleListMembers(env: Env, userId: string, organizationId: string): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const members = await ctx.storage.listOrganizationUsers(organizationId);
  const data = await Promise.all(members.map((member) => memberToResponse(ctx.storage, member)));
  return jsonResponse({ data, object: 'list', continuationToken: null });
}

async function handleInviteMembers(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid JSON', 400);
  const emails: string[] = Array.isArray(body.emails)
    ? body.emails.map(normalizeEmail).filter(Boolean)
    : body.email
      ? [normalizeEmail(body.email)]
      : [];
  if (!emails.length) return errorResponse('At least one email is required', 400);
  const type = Number(body.type ?? OrganizationUserType.User);
  if (![0, 1, 2, 3].includes(type)) return errorResponse('Invalid member type', 400);
  if (type === OrganizationUserType.Owner && ctx.member!.type !== OrganizationUserType.Owner) {
    return errorResponse('Only an owner can invite another owner', 403);
  }
  const collections = parseCollectionAccessInput(body.collections) || [];
  const known = new Set((await ctx.storage.listCollections(organizationId)).map((c) => c.id));
  for (const entry of collections) {
    if (!known.has(entry.id)) return errorResponse('Collection not found', 400);
  }

  const now = new Date().toISOString();
  const invited: OrganizationUserWithName[] = [];
  for (const email of Array.from(new Set(emails))) {
    const existing = await ctx.storage.getMembershipByEmail(organizationId, email);
    if (existing && existing.status !== OrganizationUserStatus.Revoked) {
      continue;
    }
    const invitedUser = await ctx.storage.getUser(email);
    let member: OrganizationUserWithName;
    if (existing) {
      member = {
        ...existing,
        userId: invitedUser?.id ?? existing.userId,
        type: type as OrganizationUserType,
        status: OrganizationUserStatus.Invited,
        key: null,
        accessAll: !!body.accessAll,
        updatedAt: now,
      };
      await ctx.storage.saveOrganizationUser(member);
    } else {
      member = {
        id: generateUUID(),
        organizationId,
        userId: invitedUser?.id ?? null,
        email,
        type: type as OrganizationUserType,
        status: OrganizationUserStatus.Invited,
        key: null,
        accessAll: !!body.accessAll,
        permissions: null,
        createdAt: now,
        updatedAt: now,
        userName: invitedUser?.name ?? null,
      };
      await ctx.storage.createOrganizationUser(member);
    }
    const applyError = await applyMemberCollections(ctx.storage, organizationId, member.id, collections);
    if (applyError) return errorResponse(applyError, 400);
    invited.push(member);
  }
  if (!invited.length) return errorResponse('All invited users are already members', 400);

  await writeOrgAudit(ctx.storage, request, userId, 'organization.user.invite', 'organization', organizationId, {
    count: invited.length,
    type,
  });
  await bumpOrgRevisions(
    request,
    env,
    ctx.storage,
    organizationId,
    invited.map((m) => m.userId || '').filter(Boolean)
  );
  const data = await Promise.all(invited.map((member) => memberToResponse(ctx.storage, member)));
  return jsonResponse({ data, object: 'list', continuationToken: null });
}

async function handleAcceptOrganization(
  request: Request,
  env: Env,
  userId: string,
  currentUser: User,
  organizationId: string
): Promise<Response> {
  const storage = new StorageService(env.DB);
  const org = await storage.getOrganization(organizationId);
  if (!org) return errorResponse('Organization not found', 404);
  const member = await storage.getMembershipByEmail(organizationId, currentUser.email);
  if (!member) return errorResponse('Organization not found', 404);
  if (member.status === OrganizationUserStatus.Confirmed) {
    return errorResponse('Membership is already confirmed', 400);
  }
  if (member.status !== OrganizationUserStatus.Invited) {
    return errorResponse('Invitation is not pending', 400);
  }
  member.userId = userId;
  member.status = OrganizationUserStatus.Accepted;
  member.updatedAt = new Date().toISOString();
  await storage.saveOrganizationUser(member);
  await writeOrgAudit(storage, request, userId, 'organization.user.accept', 'organization', organizationId);
  return jsonResponse(await memberToResponse(storage, member));
}

async function loadTargetMember(
  ctx: OrgContext,
  organizationId: string,
  orgUserId: string
): Promise<OrganizationUserWithName | null> {
  return ctx.storage.getOrganizationUserById(organizationId, orgUserId);
}

function guardManageTarget(
  ctx: OrgContext,
  target: OrganizationUserWithName
): Response | null {
  if (
    ctx.member!.type === OrganizationUserType.Admin &&
    target.type === OrganizationUserType.Owner
  ) {
    return errorResponse('Admins cannot manage owners', 403);
  }
  return null;
}

async function handleGetMember(
  env: Env,
  userId: string,
  organizationId: string,
  orgUserId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireConfirmed(ctx);
  if (denied) return denied;
  if (!isOwnerOrAdmin(ctx.member!) && ctx.member!.id !== orgUserId) {
    return errorResponse('Forbidden', 403);
  }
  const target = await loadTargetMember(ctx, organizationId, orgUserId);
  if (!target) return errorResponse('Organization user not found', 404);
  return jsonResponse(await memberToResponse(ctx.storage, target));
}

async function handleUpdateMember(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string,
  orgUserId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const target = await loadTargetMember(ctx, organizationId, orgUserId);
  if (!target) return errorResponse('Organization user not found', 404);
  const guard = guardManageTarget(ctx, target);
  if (guard) return guard;
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid JSON', 400);

  if (body.type !== undefined) {
    const type = Number(body.type);
    if (![0, 1, 2, 3].includes(type)) return errorResponse('Invalid member type', 400);
    if (type === OrganizationUserType.Owner && ctx.member!.type !== OrganizationUserType.Owner) {
      return errorResponse('Only an owner can grant the owner role', 403);
    }
    if (
      target.type === OrganizationUserType.Owner &&
      type !== OrganizationUserType.Owner &&
      (await countOwners(ctx.storage, organizationId)) <= 1
    ) {
      return errorResponse('The last owner cannot be demoted', 400);
    }
    target.type = type as OrganizationUserType;
  }
  if (body.accessAll !== undefined) target.accessAll = !!body.accessAll;
  const collections = parseCollectionAccessInput(body.collections);
  if (collections) {
    const known = new Set((await ctx.storage.listCollections(organizationId)).map((c) => c.id));
    for (const entry of collections) {
      if (!known.has(entry.id)) return errorResponse('Collection not found', 400);
    }
  }
  target.updatedAt = new Date().toISOString();
  await ctx.storage.saveOrganizationUser(target);

  if (collections) {
    const applyError = await applyMemberCollections(ctx.storage, organizationId, target.id, collections);
    if (applyError) return errorResponse(applyError, 400);
  }
  await writeOrgAudit(ctx.storage, request, userId, 'organization.user.update', 'organizationUser', target.id, {
    type: target.type,
  });
  await bumpOrgRevisions(request, env, ctx.storage, organizationId, [userId, target.userId || '']);
  return jsonResponse(await memberToResponse(ctx.storage, target));
}

async function handleDeleteMember(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string,
  orgUserId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const target = await loadTargetMember(ctx, organizationId, orgUserId);
  if (!target) return errorResponse('Organization user not found', 404);
  const guard = guardManageTarget(ctx, target);
  if (guard) return guard;
  if (target.userId === userId) return errorResponse('You cannot remove yourself', 400);
  if (
    target.type === OrganizationUserType.Owner &&
    (await countOwners(ctx.storage, organizationId)) <= 1
  ) {
    return errorResponse('The last owner cannot be removed', 400);
  }
  await ctx.storage.deleteOrganizationUser(organizationId, orgUserId);
  await writeOrgAudit(ctx.storage, request, userId, 'organization.user.delete', 'organizationUser', orgUserId);
  await bumpOrgRevisions(request, env, ctx.storage, organizationId, [userId, target.userId || '']);
  return new Response(null, { status: 204 });
}

async function handleConfirmMember(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string,
  orgUserId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const target = await loadTargetMember(ctx, organizationId, orgUserId);
  if (!target) return errorResponse('Organization user not found', 404);
  const guard = guardManageTarget(ctx, target);
  if (guard) return guard;
  if (target.status !== OrganizationUserStatus.Accepted) {
    return errorResponse('Member has not accepted the invitation', 400);
  }
  const body = await readJsonBody(request);
  if (!body || !isValidEncString(body.key)) {
    return errorResponse('Organization key encrypted with the member public key is required', 400);
  }
  target.key = String(body.key).trim();
  target.status = OrganizationUserStatus.Confirmed;
  target.updatedAt = new Date().toISOString();
  await ctx.storage.saveOrganizationUser(target);
  await writeOrgAudit(ctx.storage, request, userId, 'organization.user.confirm', 'organizationUser', target.id);
  await bumpOrgRevisions(request, env, ctx.storage, organizationId, [userId, target.userId || '']);
  return jsonResponse(await memberToResponse(ctx.storage, target));
}

async function handleMemberPublicKey(
  env: Env,
  userId: string,
  organizationId: string,
  orgUserId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const target = await loadTargetMember(ctx, organizationId, orgUserId);
  if (!target || !target.userId) return errorResponse('Organization user not found', 404);
  const targetUser = await ctx.storage.getUserById(target.userId);
  if (!targetUser?.publicKey) return errorResponse('Member has no public key', 400);
  return jsonResponse({ publicKey: targetUser.publicKey, object: 'organizationUserPublicKey' });
}

async function handleRevokeMember(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string,
  orgUserId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const target = await loadTargetMember(ctx, organizationId, orgUserId);
  if (!target) return errorResponse('Organization user not found', 404);
  const guard = guardManageTarget(ctx, target);
  if (guard) return guard;
  if (target.userId === userId) return errorResponse('You cannot revoke yourself', 400);
  if (
    target.type === OrganizationUserType.Owner &&
    (await countOwners(ctx.storage, organizationId)) <= 1
  ) {
    return errorResponse('The last owner cannot be revoked', 400);
  }
  target.status = OrganizationUserStatus.Revoked;
  target.key = null;
  target.updatedAt = new Date().toISOString();
  await ctx.storage.saveOrganizationUser(target);
  await writeOrgAudit(ctx.storage, request, userId, 'organization.user.revoke', 'organizationUser', target.id);
  await bumpOrgRevisions(request, env, ctx.storage, organizationId, [userId, target.userId || '']);
  return jsonResponse(await memberToResponse(ctx.storage, target));
}

async function handleRestoreMember(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string,
  orgUserId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const target = await loadTargetMember(ctx, organizationId, orgUserId);
  if (!target) return errorResponse('Organization user not found', 404);
  const guard = guardManageTarget(ctx, target);
  if (guard) return guard;
  if (target.status !== OrganizationUserStatus.Revoked) {
    return errorResponse('Member is not revoked', 400);
  }
  // Key was dropped at revoke time; member must be re-confirmed.
  target.status = target.userId ? OrganizationUserStatus.Accepted : OrganizationUserStatus.Invited;
  target.key = null;
  target.updatedAt = new Date().toISOString();
  await ctx.storage.saveOrganizationUser(target);
  await writeOrgAudit(ctx.storage, request, userId, 'organization.user.restore', 'organizationUser', target.id);
  await bumpOrgRevisions(request, env, ctx.storage, organizationId, [userId, target.userId || '']);
  return jsonResponse(await memberToResponse(ctx.storage, target));
}

async function handleReinviteMember(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string,
  orgUserId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const target = await loadTargetMember(ctx, organizationId, orgUserId);
  if (!target) return errorResponse('Organization user not found', 404);
  if (target.status !== OrganizationUserStatus.Invited) {
    return errorResponse('Member is not in invited state', 400);
  }
  // No mail channel: reinvite only refreshes the invite timestamp.
  target.updatedAt = new Date().toISOString();
  await ctx.storage.saveOrganizationUser(target);
  await writeOrgAudit(ctx.storage, request, userId, 'organization.user.reinvite', 'organizationUser', target.id);
  return jsonResponse(await memberToResponse(ctx.storage, target));
}

// --- Collections ---

async function handleListOrgCollections(
  env: Env,
  userId: string,
  organizationId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireConfirmed(ctx);
  if (denied) return denied;
  const accessible = await listAccessibleCollections(env.DB, ctx.member!);
  return jsonResponse({
    data: accessible.map(({ collection, access }) => collectionToResponse(collection, access)),
    object: 'list',
    continuationToken: null,
  });
}

async function applyCollectionUsers(
  storage: StorageService,
  organizationId: string,
  collectionId: string,
  input: Array<{ id: string; readOnly: boolean; hidePasswords: boolean; manage: boolean }>
): Promise<string | null> {
  const members = await storage.listOrganizationUsers(organizationId);
  const known = new Set(members.map((m) => m.id));
  for (const entry of input) {
    if (!known.has(entry.id)) return 'Organization user not found';
  }
  await storage.replaceCollectionMemberAccess(
    collectionId,
    input.map((entry) => ({
      collectionId,
      organizationUserId: entry.id,
      readOnly: entry.readOnly,
      hidePasswords: entry.hidePasswords,
      manage: entry.manage,
    }))
  );
  return null;
}

async function handleCreateCollection(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid JSON', 400);
  if (!isValidEncString(body.name)) {
    return errorResponse('Collection name must be an encrypted string', 400);
  }
  const users = parseCollectionAccessInput(body.users);
  if (users) {
    const members = await ctx.storage.listOrganizationUsers(organizationId);
    const known = new Set(members.map((m) => m.id));
    for (const entry of users) {
      if (!known.has(entry.id)) return errorResponse('Organization user not found', 400);
    }
  }
  const now = new Date().toISOString();
  const collection: Collection = {
    id: generateUUID(),
    organizationId,
    name: String(body.name).trim(),
    externalId: body.externalId ? String(body.externalId) : null,
    createdAt: now,
    updatedAt: now,
  };
  await ctx.storage.createCollection(collection);
  if (users) {
    const applyError = await applyCollectionUsers(ctx.storage, organizationId, collection.id, users);
    if (applyError) return errorResponse(applyError, 400);
  }
  await writeOrgAudit(ctx.storage, request, userId, 'collection.create', 'collection', collection.id);
  await bumpOrgRevisions(request, env, ctx.storage, organizationId, [userId]);
  return jsonResponse(collectionToResponse(collection, { readOnly: false, hidePasswords: false, manage: true }));
}

async function loadAccessibleCollection(
  ctx: OrgContext,
  env: Env,
  collectionId: string
): Promise<{ collection: Collection; access: { readOnly: boolean; hidePasswords: boolean; manage: boolean } } | null> {
  const accessible = await listAccessibleCollections(env.DB, ctx.member!);
  const found = accessible.find((entry) => entry.collection.id === collectionId);
  return found ? { collection: found.collection, access: found.access } : null;
}

async function handleGetCollection(
  env: Env,
  userId: string,
  organizationId: string,
  collectionId: string,
  details: boolean
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireConfirmed(ctx);
  if (denied) return denied;
  const found = await loadAccessibleCollection(ctx, env, collectionId);
  if (!found) return errorResponse('Collection not found', 404);
  const response = collectionToResponse(found.collection, found.access);
  if (details) {
    if (!isOwnerOrAdmin(ctx.member!) && !found.access.manage) {
      return errorResponse('Forbidden', 403);
    }
    const accesses = await ctx.storage.listCollectionAccessForCollection(collectionId);
    response.users = accesses.map((access) => ({
      id: access.organizationUserId,
      readOnly: access.readOnly,
      hidePasswords: access.hidePasswords,
      manage: access.manage,
    }));
    response.groups = [];
    response.object = 'collectionDetails';
  }
  return jsonResponse(response);
}

async function handleUpdateCollection(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string,
  collectionId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireConfirmed(ctx);
  if (denied) return denied;
  const collection = await ctx.storage.getCollection(organizationId, collectionId);
  if (!collection) return errorResponse('Collection not found', 404);
  const found = await loadAccessibleCollection(ctx, env, collectionId);
  const canManage = isOwnerOrAdmin(ctx.member!) || !!found?.access.manage;
  if (!canManage) return errorResponse('Forbidden', 403);
  const body = await readJsonBody(request);
  if (!body) return errorResponse('Invalid JSON', 400);
  if (body.name !== undefined) {
    if (!isValidEncString(body.name)) {
      return errorResponse('Collection name must be an encrypted string', 400);
    }
    collection.name = String(body.name).trim();
  }
  if (body.externalId !== undefined) {
    collection.externalId = body.externalId ? String(body.externalId) : null;
  }
  collection.updatedAt = new Date().toISOString();
  await ctx.storage.saveCollection(collection);
  const users = parseCollectionAccessInput(body.users);
  if (users) {
    const applyError = await applyCollectionUsers(ctx.storage, organizationId, collectionId, users);
    if (applyError) return errorResponse(applyError, 400);
  }
  await writeOrgAudit(ctx.storage, request, userId, 'collection.update', 'collection', collectionId);
  await bumpOrgRevisions(request, env, ctx.storage, organizationId, [userId]);
  const access = found?.access ?? { readOnly: false, hidePasswords: false, manage: true };
  return jsonResponse(collectionToResponse(collection, access));
}

async function handleDeleteCollection(
  request: Request,
  env: Env,
  userId: string,
  organizationId: string,
  collectionId: string
): Promise<Response> {
  const ctx = await loadOrgContext(env, organizationId, userId);
  if (!ctx) return errorResponse('Organization not found', 404);
  const denied = requireAdmin(ctx);
  if (denied) return denied;
  const collection = await ctx.storage.getCollection(organizationId, collectionId);
  if (!collection) return errorResponse('Collection not found', 404);
  await ctx.storage.deleteCollection(organizationId, collectionId);
  await writeOrgAudit(ctx.storage, request, userId, 'collection.delete', 'collection', collectionId);
  await bumpOrgRevisions(request, env, ctx.storage, organizationId, [userId]);
  return new Response(null, { status: 204 });
}

/** GET /api/collections — every collection the actor can access, all orgs. */
export async function handleListAllCollections(
  env: Env,
  userId: string,
  currentUser: User
): Promise<Response> {
  const storage = new StorageService(env.DB);
  const memberships = await storage.listMembershipsForUser(userId, currentUser.email);
  const data: Array<Record<string, unknown>> = [];
  for (const { member } of memberships) {
    if (!isConfirmed(member) || member.userId !== userId) continue;
    const accessible = await listAccessibleCollections(env.DB, member);
    for (const { collection, access } of accessible) {
      data.push(collectionToResponse(collection, access));
    }
  }
  return jsonResponse({ data, object: 'list', continuationToken: null });
}

export async function handleOrganizationRoute(
  request: Request,
  env: Env,
  userId: string,
  currentUser: User,
  path: string,
  method: string
): Promise<Response | null> {
  if (path === '/api/collections') {
    if (method === 'GET') return handleListAllCollections(env, userId, currentUser);
    return errorResponse('Method not allowed', 405);
  }
  if (path.startsWith('/api/collections/')) {
    return errorResponse('Not found', 404);
  }
  if (path === '/api/organizations') {
    if (method === 'GET') return handleListOrganizations(env, userId, currentUser);
    if (method === 'POST') return handleCreateOrganization(request, env, userId, currentUser);
    return errorResponse('Method not allowed', 405);
  }
  const match = path.match(/^\/api\/organizations\/([a-f0-9-]+)(\/.*)?$/i);
  if (!match) return null;
  const organizationId = match[1];
  const sub = match[2] || '';

  if (sub === '' || sub === '/') {
    if (method === 'GET') return handleGetOrganization(env, userId, organizationId);
    if (method === 'PUT' || method === 'POST') return handleUpdateOrganization(request, env, userId, organizationId);
    if (method === 'DELETE') return handleDeleteOrganization(request, env, userId, organizationId);
    return errorResponse('Method not allowed', 405);
  }
  if (sub === '/delete' && (method === 'POST' || method === 'DELETE')) {
    return handleDeleteOrganization(request, env, userId, organizationId);
  }
  if (sub === '/accept' && method === 'POST') {
    return handleAcceptOrganization(request, env, userId, currentUser, organizationId);
  }
  if (sub === '/users') {
    if (method === 'GET') return handleListMembers(env, userId, organizationId);
    return errorResponse('Method not allowed', 405);
  }
  if (sub === '/users/invite' && method === 'POST') {
    return handleInviteMembers(request, env, userId, organizationId);
  }
  const userMatch = sub.match(/^\/users\/([a-f0-9-]+)(\/.*)?$/i);
  if (userMatch) {
    const orgUserId = userMatch[1];
    const userSub = userMatch[2] || '';
    if (userSub === '' || userSub === '/') {
      if (method === 'GET') return handleGetMember(env, userId, organizationId, orgUserId);
      if (method === 'PUT' || method === 'POST') return handleUpdateMember(request, env, userId, organizationId, orgUserId);
      if (method === 'DELETE') return handleDeleteMember(request, env, userId, organizationId, orgUserId);
      return errorResponse('Method not allowed', 405);
    }
    if (userSub === '/confirm' && method === 'POST') {
      return handleConfirmMember(request, env, userId, organizationId, orgUserId);
    }
    if (userSub === '/public-key' && method === 'GET') {
      return handleMemberPublicKey(env, userId, organizationId, orgUserId);
    }
    if (userSub === '/revoke' && (method === 'POST' || method === 'PUT')) {
      return handleRevokeMember(request, env, userId, organizationId, orgUserId);
    }
    if (userSub === '/restore' && (method === 'POST' || method === 'PUT')) {
      return handleRestoreMember(request, env, userId, organizationId, orgUserId);
    }
    if (userSub === '/reinvite' && method === 'POST') {
      return handleReinviteMember(request, env, userId, organizationId, orgUserId);
    }
    if (userSub === '/delete' && (method === 'POST' || method === 'DELETE')) {
      return handleDeleteMember(request, env, userId, organizationId, orgUserId);
    }
    return errorResponse('Not found', 404);
  }
  if (sub === '/collections') {
    if (method === 'GET') return handleListOrgCollections(env, userId, organizationId);
    if (method === 'POST') return handleCreateCollection(request, env, userId, organizationId);
    return errorResponse('Method not allowed', 405);
  }
  const collectionMatch = sub.match(/^\/collections\/([a-f0-9-]+)(\/.*)?$/i);
  if (collectionMatch) {
    const collectionId = collectionMatch[1];
    const collectionSub = collectionMatch[2] || '';
    if (collectionSub === '' || collectionSub === '/') {
      if (method === 'GET') return handleGetCollection(env, userId, organizationId, collectionId, false);
      if (method === 'PUT' || method === 'POST') return handleUpdateCollection(request, env, userId, organizationId, collectionId);
      if (method === 'DELETE') return handleDeleteCollection(request, env, userId, organizationId, collectionId);
      return errorResponse('Method not allowed', 405);
    }
    if (collectionSub === '/details' && method === 'GET') {
      return handleGetCollection(env, userId, organizationId, collectionId, true);
    }
    if (collectionSub === '/delete' && (method === 'POST' || method === 'DELETE')) {
      return handleDeleteCollection(request, env, userId, organizationId, collectionId);
    }
    return errorResponse('Not found', 404);
  }
  return errorResponse('Not found', 404);
}
