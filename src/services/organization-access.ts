import type { Cipher, Collection, OrganizationUser } from '../types';
import { OrganizationUserStatus, OrganizationUserType } from '../types';
import {
  getCipherCollectionIds,
  getMembership,
  listCollectionAccessForMember,
  listCollections,
  type OrganizationUserWithName,
} from './storage-organization-repo';

// Server-side permission matrix for organizations (T20261214-016 design §4).
// Every organization/cipher/attachment handler must go through these helpers;
// clients only ever see the computed edit/viewPassword/permissions flags.

export function isOwnerOrAdmin(member: OrganizationUser): boolean {
  return member.type === OrganizationUserType.Owner || member.type === OrganizationUserType.Admin;
}

export function isConfirmed(member: OrganizationUser | null | undefined): member is OrganizationUserWithName {
  return !!member && member.status === OrganizationUserStatus.Confirmed;
}

/** Owner/Admin and accessAll members reach every collection in the org. */
export function hasAllCollectionAccess(member: OrganizationUser): boolean {
  return isOwnerOrAdmin(member) || member.accessAll;
}

export interface CollectionAccessFlags {
  readOnly: boolean;
  hidePasswords: boolean;
  manage: boolean;
}

export interface AccessibleCollection {
  collection: Collection;
  access: CollectionAccessFlags;
}

/**
 * Collections a confirmed member can see, with their effective flags.
 * Owner/Admin: all, writable, passwords never hidden, manage.
 * accessAll Manager/User: all, writable, passwords visible, no manage
 *   (manage stays per-collection assignment only, per design matrix).
 * Others: only assigned collections with their stored flags.
 */
export async function listAccessibleCollections(
  db: D1Database,
  member: OrganizationUserWithName
): Promise<AccessibleCollection[]> {
  if (!isConfirmed(member)) return [];
  const collections = await listCollections(db, member.organizationId);
  if (isOwnerOrAdmin(member)) {
    return collections.map((collection) => ({
      collection,
      access: { readOnly: false, hidePasswords: false, manage: true },
    }));
  }
  const assigned = new Map(
    (await listCollectionAccessForMember(db, member.id)).map((access) => [access.collectionId, access])
  );
  const out: AccessibleCollection[] = [];
  for (const collection of collections) {
    const access = assigned.get(collection.id);
    if (access) {
      out.push({
        collection,
        access: { readOnly: access.readOnly, hidePasswords: access.hidePasswords, manage: access.manage },
      });
    } else if (member.accessAll) {
      out.push({ collection, access: { readOnly: false, hidePasswords: false, manage: false } });
    }
  }
  return out;
}

export async function getCollectionAccess(
  db: D1Database,
  member: OrganizationUserWithName,
  collectionId: string
): Promise<CollectionAccessFlags | null> {
  const accessible = await listAccessibleCollections(db, member);
  return accessible.find((entry) => entry.collection.id === collectionId)?.access ?? null;
}

export interface CipherAccess {
  /** Personal cipher owned by the actor, or organization cipher. */
  kind: 'personal' | 'organization';
  member: OrganizationUserWithName | null;
  collectionIds: string[];
  canView: boolean;
  canEdit: boolean;
  canDelete: boolean;
  viewPassword: boolean;
}

const NO_ACCESS: Omit<CipherAccess, 'kind' | 'member' | 'collectionIds'> = {
  canView: false,
  canEdit: false,
  canDelete: false,
  viewPassword: false,
};

/**
 * Effective access of `userId` to a cipher. Personal ciphers: creator only.
 * Organization ciphers: confirmed members only, scoped by collection access.
 * Delete: Owner/Admin anywhere; Manager in a manage collection; User only
 * own-created ciphers in a writable collection (design matrix).
 */
export async function getCipherAccess(
  db: D1Database,
  cipher: Cipher,
  userId: string
): Promise<CipherAccess> {
  const organizationId = cipher.organizationId ?? null;
  if (!organizationId) {
    const own = cipher.userId === userId;
    return {
      kind: 'personal',
      member: null,
      collectionIds: [],
      canView: own,
      canEdit: own,
      canDelete: own,
      viewPassword: own,
    };
  }

  const collectionIds = cipher.collectionIds?.length
    ? cipher.collectionIds
    : await getCipherCollectionIds(db, cipher.id);
  const member = await getMembership(db, organizationId, userId);
  if (!isConfirmed(member)) {
    return { kind: 'organization', member, collectionIds, ...NO_ACCESS };
  }
  if (isOwnerOrAdmin(member)) {
    return {
      kind: 'organization',
      member,
      collectionIds,
      canView: true,
      canEdit: true,
      canDelete: true,
      viewPassword: true,
    };
  }

  const accessible = await listAccessibleCollections(db, member);
  const byId = new Map(accessible.map((entry) => [entry.collection.id, entry.access]));
  // An org cipher in no collection is only reachable via accessAll.
  const relevant = collectionIds.length
    ? collectionIds.map((id) => byId.get(id)).filter((a): a is CollectionAccessFlags => !!a)
    : member.accessAll
      ? [{ readOnly: false, hidePasswords: false, manage: false }]
      : [];
  if (!relevant.length) {
    return { kind: 'organization', member, collectionIds, ...NO_ACCESS };
  }
  const canEdit = relevant.some((access) => !access.readOnly);
  const viewPassword = relevant.some((access) => !access.hidePasswords);
  const canDelete =
    (member.type === OrganizationUserType.Manager && relevant.some((access) => access.manage)) ||
    (cipher.userId === userId && canEdit);
  return {
    kind: 'organization',
    member,
    collectionIds,
    canView: true,
    canEdit,
    canDelete,
    viewPassword,
  };
}

/**
 * Validate that a confirmed member may place a cipher into the given
 * collections (all must exist in the org and be writable for the member).
 * Empty collection list is only allowed for Owner/Admin/accessAll.
 */
export async function validateCipherCollections(
  db: D1Database,
  member: OrganizationUserWithName,
  collectionIds: string[]
): Promise<string | null> {
  if (!isConfirmed(member)) return 'Organization membership is not confirmed';
  const unique = Array.from(new Set(collectionIds));
  if (!unique.length) {
    return hasAllCollectionAccess(member)
      ? null
      : 'At least one collection is required';
  }
  const collections = await listCollections(db, member.organizationId);
  const known = new Set(collections.map((collection) => collection.id));
  for (const id of unique) {
    if (!known.has(id)) return 'Collection not found';
  }
  if (isOwnerOrAdmin(member) || member.accessAll) {
    // accessAll members still respect explicit readOnly assignments.
    if (isOwnerOrAdmin(member)) return null;
  }
  const accessible = await listAccessibleCollections(db, member);
  const byId = new Map(accessible.map((entry) => [entry.collection.id, entry.access]));
  for (const id of unique) {
    const access = byId.get(id);
    if (!access) return 'Collection not found';
    if (access.readOnly) return 'Collection is read-only';
  }
  return null;
}
