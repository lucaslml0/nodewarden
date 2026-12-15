import type { Cipher, ProfileOrganization, VaultCollection } from './types';

/** OrganizationUserStatus.Confirmed */
export const ORGANIZATION_USER_STATUS_CONFIRMED = 2;

/**
 * Organizations offered by the vault organization filter. The server already
 * limits profile.organizations to Confirmed memberships (unconfirmed ones get
 * no profile entry, no collections and no organization ciphers in sync), so
 * this status check is a defensive restatement of that contract, mirroring
 * CopyToOrganizationDialog.
 */
export function confirmedProfileOrganizations(
  organizations: ProfileOrganization[] | null | undefined
): ProfileOrganization[] {
  return (organizations || []).filter(
    (org) => !!org && !!org.id && org.status === ORGANIZATION_USER_STATUS_CONFIRMED
  );
}

/**
 * Whether a cipher belongs to the selected organization filter bucket:
 * `null` selects personal items (no organizationId), a concrete id selects
 * only that organization's items.
 */
export function matchesOrganizationFilter(
  cipher: Pick<Cipher, 'organizationId'>,
  organizationId: string | null
): boolean {
  const cipherOrganizationId = cipher.organizationId || null;
  if (organizationId === null) return cipherOrganizationId === null;
  return cipherOrganizationId === organizationId;
}

/** Display name for a collection: decrypted name, then raw name, then id. */
export function collectionDisplayName(
  collection: Pick<VaultCollection, 'id' | 'name' | 'decName'>
): string {
  return collection.decName || collection.name || collection.id;
}

/**
 * Collections of one organization, sorted by display name. Callers pass only
 * Confirmed organizations, so collections of unconfirmed organizations never
 * reach the filter (the server does not sync them either).
 */
export function collectionsForOrganization(
  collections: VaultCollection[] | null | undefined,
  organizationId: string
): VaultCollection[] {
  const collator = new Intl.Collator(undefined, { sensitivity: 'base', numeric: true });
  return (collections || [])
    .filter((collection) => !!collection && !!collection.id && collection.organizationId === organizationId)
    .sort((a, b) =>
      collator.compare(collectionDisplayName(a), collectionDisplayName(b)) ||
      String(a.id).localeCompare(String(b.id))
    );
}

/**
 * Whether a cipher belongs to the selected collection filter bucket: it must
 * belong to the organization and list the collection in collectionIds.
 */
export function matchesCollectionFilter(
  cipher: Pick<Cipher, 'organizationId' | 'collectionIds'>,
  organizationId: string,
  collectionId: string
): boolean {
  if (!cipher.organizationId || cipher.organizationId !== organizationId) return false;
  return Array.isArray(cipher.collectionIds) && cipher.collectionIds.includes(collectionId);
}
