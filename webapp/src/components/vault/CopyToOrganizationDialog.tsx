import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import ConfirmDialog from '@/components/ConfirmDialog';
import {
  copyCipherToOrganization,
  listOrganizationCollections,
  type OrganizationCollection,
} from '@/lib/api/organizations';
import type { AuthedFetch } from '@/lib/api/shared';
import { base64ToBytes } from '@/lib/crypto';
import { t } from '@/lib/i18n';
import {
  decryptOrganizationText,
  unwrapOrganizationKey,
  type OrganizationKeyParts,
} from '@/lib/organization-crypto';
import type { Cipher, Profile, SessionState } from '@/lib/types';

// Bulk "copy selected items to an organization" dialog for /vault. Only
// Confirmed memberships (profile.organizations) are offered; collections are
// limited to ones the user can write to. Each item is copied independently
// and the result lists successes/failures instead of failing silently.

interface CopyToOrganizationDialogProps {
  open: boolean;
  authedFetch: AuthedFetch | null;
  session: SessionState | null;
  profile: Profile | null;
  /** Selected (decrypted) ciphers to copy. */
  ciphers: Cipher[];
  /** All decrypted ciphers, for the same-name hint. */
  allCiphers: Cipher[];
  onClose: () => void;
  /** Called after a copy run finishes (success count may be 0). */
  onCopied: (successCount: number) => void;
}

interface CopyFailure {
  name: string;
  reason: string;
}

const STATUS_CONFIRMED = 2;

export default function CopyToOrganizationDialog(props: CopyToOrganizationDialogProps) {
  const organizations = useMemo(
    () => (props.profile?.organizations || []).filter((org) => org.status === STATUS_CONFIRMED),
    [props.profile?.organizations]
  );
  const [organizationId, setOrganizationId] = useState('');
  const [orgKey, setOrgKey] = useState<OrganizationKeyParts | null>(null);
  const [collections, setCollections] = useState<OrganizationCollection[]>([]);
  const [collectionIds, setCollectionIds] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [copying, setCopying] = useState(false);
  const [result, setResult] = useState<{ success: number; failures: CopyFailure[] } | null>(null);
  const loadTokenRef = useRef(0);

  const passkeyCount = props.ciphers.filter(
    (cipher) => Array.isArray(cipher.login?.fido2Credentials) && cipher.login.fido2Credentials.length > 0
  ).length;
  const sameNameHint = useMemo(() => {
    if (!organizationId) return '';
    const existing = new Set(
      props.allCiphers
        .filter((cipher) => cipher.organizationId === organizationId && !cipher.deletedDate)
        .map((cipher) => (cipher.decName || '').trim().toLowerCase())
        .filter(Boolean)
    );
    const names = props.ciphers
      .map((cipher) => (cipher.decName || '').trim())
      .filter((name) => name && existing.has(name.toLowerCase()));
    return Array.from(new Set(names)).join(', ');
  }, [organizationId, props.allCiphers, props.ciphers]);

  // Reset whenever the dialog opens; default to the first organization.
  useEffect(() => {
    if (!props.open) return;
    setResult(null);
    setCollectionIds([]);
    setOrganizationId((current) =>
      organizations.some((org) => org.id === current) ? current : organizations[0]?.id || ''
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.open]);

  // Unwrap the target organization's key and load its writable collections.
  useEffect(() => {
    if (!props.open || !organizationId || !props.authedFetch) return;
    const org = organizations.find((item) => item.id === organizationId);
    if (!org) return;
    const token = ++loadTokenRef.current;
    setLoading(true);
    setLoadError('');
    setOrgKey(null);
    setCollections([]);
    setCollectionIds([]);
    void (async () => {
      try {
        let unwrapped: OrganizationKeyParts | null = null;
        const { session, profile } = props;
        if (org.key && profile?.privateKey && session?.symEncKey && session?.symMacKey) {
          try {
            unwrapped = await unwrapOrganizationKey(
              org.key,
              profile.privateKey,
              base64ToBytes(session.symEncKey),
              base64ToBytes(session.symMacKey)
            );
          } catch {
            unwrapped = null;
          }
        }
        if (token !== loadTokenRef.current) return;
        if (!unwrapped) {
          setLoadError(t('txt_org_key_unavailable'));
          return;
        }
        setOrgKey(unwrapped);
        const rows = await listOrganizationCollections(props.authedFetch!, org.id);
        const writable = rows.filter((collection) => !collection.readOnly);
        await Promise.all(
          writable.map(async (collection) => {
            try {
              collection.decName = await decryptOrganizationText(collection.name, unwrapped!);
            } catch {
              collection.decName = '';
            }
          })
        );
        if (token !== loadTokenRef.current) return;
        setCollections(writable);
        if (writable.length === 1) setCollectionIds([writable[0].id]);
      } catch (error) {
        if (token !== loadTokenRef.current) return;
        setLoadError(error instanceof Error && error.message ? error.message : t('txt_org_load_failed'));
      } finally {
        if (token === loadTokenRef.current) setLoading(false);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.open, organizationId]);

  async function handleCopy(): Promise<void> {
    if (!props.authedFetch || !orgKey || !organizationId || !collectionIds.length || copying) return;
    setCopying(true);
    const failures: CopyFailure[] = [];
    let success = 0;
    for (const cipher of props.ciphers) {
      try {
        await copyCipherToOrganization(props.authedFetch, cipher, organizationId, collectionIds, orgKey);
        success += 1;
      } catch (error) {
        failures.push({
          name: cipher.decName || t('txt_no_name'),
          reason: error instanceof Error && error.message ? error.message : t('txt_org_load_failed'),
        });
      }
    }
    setCopying(false);
    setResult({ success, failures });
    props.onCopied(success);
  }

  const done = result !== null;
  return (
    <ConfirmDialog
      open={props.open}
      title={t('txt_org_copy_to_organization')}
      message={t('txt_org_copy_selected_message', { count: props.ciphers.length })}
      confirmText={done ? t('txt_close') : copying ? t('txt_org_copying') : t('txt_org_copy')}
      cancelText={t('txt_cancel')}
      hideCancel={done}
      confirmDisabled={
        !done && (copying || loading || !orgKey || !organizationId || !collectionIds.length || !props.ciphers.length)
      }
      cancelDisabled={copying}
      onConfirm={() => {
        if (done) props.onClose();
        else void handleCopy();
      }}
      onCancel={props.onClose}
    >
      {!organizations.length ? (
        <div className="local-error">{t('txt_org_no_organizations')}</div>
      ) : (
        <>
          <label className="field">
            <span>{t('txt_org_select_organization')}</span>
            <select
              className="input"
              value={organizationId}
              disabled={copying || done}
              onInput={(e) => setOrganizationId((e.currentTarget as HTMLSelectElement).value)}
            >
              {organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>{t('txt_org_select_collections')}</span>
            <div className="stack">
              {collections.map((collection) => (
                <label key={collection.id} className="checkbox-inline">
                  <input
                    type="checkbox"
                    checked={collectionIds.includes(collection.id)}
                    disabled={copying || done}
                    onInput={(e) => {
                      const checked = (e.currentTarget as HTMLInputElement).checked;
                      setCollectionIds((ids) =>
                        checked ? [...ids, collection.id] : ids.filter((id) => id !== collection.id)
                      );
                    }}
                  />
                  <span>{collection.decName || t('txt_dash')}</span>
                </label>
              ))}
              {!loading && !loadError && !collections.length && (
                <span className="field-help">{t('txt_org_no_writable_collections')}</span>
              )}
            </div>
          </label>
          {!!passkeyCount && (
            <div className="field-help">{t('txt_org_copy_passkey_warning', { count: passkeyCount })}</div>
          )}
          {!!sameNameHint && (
            <div className="field-help">{t('txt_org_copy_same_name_warning', { names: sameNameHint })}</div>
          )}
          {!!loadError && <div className="local-error">{loadError}</div>}
          {done && (
            <div className="stack">
              <div>
                {t('txt_org_copy_result', { success: result.success, failed: result.failures.length })}
              </div>
              {!!result.failures.length && (
                <>
                  <div>{t('txt_org_copy_failed_items')}</div>
                  <ul>
                    {result.failures.map((failure, index) => (
                      <li key={index}>
                        {failure.name} — {failure.reason}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          )}
        </>
      )}
    </ConfirmDialog>
  );
}
