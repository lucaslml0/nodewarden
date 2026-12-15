import type { Cipher, ProfileOrganization } from './types';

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
