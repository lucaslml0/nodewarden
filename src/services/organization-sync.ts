import type {
  Cipher,
  Collection,
  CollectionResponse,
  Organization,
  ProfileOrganizationResponse,
  User,
} from '../types';
import { OrganizationUserStatus } from '../types';
import {
  getCipherAccess,
  isConfirmed,
  isOwnerOrAdmin,
  listAccessibleCollections,
  type CipherAccess,
} from './organization-access';
import {
  getCipherCollectionIdsMap,
  listMembershipsForUser,
  type OrganizationUserWithName,
} from './storage-organization-repo';
import { getOrganizationCiphers } from './storage-cipher-repo';

// Sync/profile organization payloads (T20261214-016 milestone 3, design §3).
// All visibility/permission decisions go through organization-access.ts
// (milestone 2 matrix); this file only shapes responses and loads rows.

export function defaultOrganizationPermissions(
  member: OrganizationUserWithName
): Record<string, boolean> {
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

/**
 * Profile organization entry. Invited/Accepted memberships are listed (with
 * key=null) so the invited account can discover and accept the invite;
 * Revoked memberships are omitted entirely. The organization key is only
 * released to Confirmed members.
 */
export function profileOrganizationResponse(
  organization: Organization,
  member: OrganizationUserWithName
): ProfileOrganizationResponse {
  return {
    id: organization.id,
    name: organization.name,
    status: member.status,
    type: member.type,
    enabled: true,
    key: isConfirmed(member) ? member.key : null,
    permissions: defaultOrganizationPermissions(member),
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
    object: 'profileOrganization',
  };
}

export function collectionResponse(
  collection: Collection,
  access?: { readOnly: boolean; hidePasswords: boolean; manage: boolean }
): CollectionResponse {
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

export async function loadProfileOrganizations(
  db: D1Database,
  user: Pick<User, 'id' | 'email'>
): Promise<ProfileOrganizationResponse[]> {
  const memberships = await listMembershipsForUser(db, user.id, user.email);
  return memberships
    .filter(({ member }) => member.status !== OrganizationUserStatus.Revoked)
    .map(({ organization, member }) => profileOrganizationResponse(organization, member));
}

export interface OrganizationSyncData {
  profileOrganizations: ProfileOrganizationResponse[];
  collections: CollectionResponse[];
  ciphers: Array<{ cipher: Cipher; access: CipherAccess }>;
}

/**
 * Everything /api/sync needs for organizations: profile entries for every
 * non-revoked membership, plus accessible collections and viewable ciphers
 * for Confirmed memberships only. Unconfirmed/Revoked members and outsiders
 * get no collections and no organization ciphers.
 */
export async function loadOrganizationSyncData(
  db: D1Database,
  user: Pick<User, 'id' | 'email'>
): Promise<OrganizationSyncData> {
  const memberships = await listMembershipsForUser(db, user.id, user.email);
  const profileOrganizations = memberships
    .filter(({ member }) => member.status !== OrganizationUserStatus.Revoked)
    .map(({ organization, member }) => profileOrganizationResponse(organization, member));

  const confirmed = memberships.filter(({ member }) => isConfirmed(member));
  if (!confirmed.length) {
    return { profileOrganizations, collections: [], ciphers: [] };
  }

  const collections: CollectionResponse[] = [];
  for (const { organization, member } of confirmed) {
    const accessible = await listAccessibleCollections(db, member);
    for (const { collection, access } of accessible) {
      collections.push(collectionResponse(collection, access));
    }
  }

  const orgCiphers = await getOrganizationCiphers(
    db,
    confirmed.map(({ organization }) => organization.id)
  );
  const collectionIdsMap = await getCipherCollectionIdsMap(
    db,
    orgCiphers.map((cipher) => cipher.id)
  );

  const ciphers: OrganizationSyncData['ciphers'] = [];
  for (const cipher of orgCiphers) {
    cipher.collectionIds = collectionIdsMap.get(cipher.id) || [];
    const access = await getCipherAccess(db, cipher, user.id);
    if (access.canView) {
      cipher.collectionIds = access.collectionIds;
      ciphers.push({ cipher, access });
    }
  }

  return { profileOrganizations, collections, ciphers };
}
