import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { Plus, RefreshCw, Trash2 } from 'lucide-preact';
import { deriveLoginHash } from '@/lib/api/auth';
import {
  acceptOrganization,
  confirmOrganizationMember,
  createOrganization,
  createOrganizationCollection,
  deleteOrganization,
  deleteOrganizationCollection,
  deleteOrganizationMember,
  getOrganizationCollectionDetails,
  getOrganizationMemberPublicKey,
  inviteOrganizationMembers,
  listOrganizationCollections,
  listOrganizationMembers,
  listOrganizations,
  restoreOrganizationMember,
  revokeOrganizationMember,
  shareCipherToOrganization,
  updateOrganization,
  updateOrganizationCollection,
  updateOrganizationMember,
  type CollectionAccessInput,
  type OrganizationCollection,
  type OrganizationMember,
  type OrganizationSummary,
} from '@/lib/api/organizations';
import type { AuthedFetch } from '@/lib/api/shared';
import { base64ToBytes } from '@/lib/crypto';
import { t } from '@/lib/i18n';
import {
  decryptOrganizationText,
  encryptOrganizationKeyForMember,
  encryptOrganizationText,
  generateOrganizationMaterial,
  unwrapOrganizationKey,
  type OrganizationKeyParts,
} from '@/lib/organization-crypto';
import type { Cipher, Profile, ProfileOrganization, SessionState } from '@/lib/types';

// Organizations management (milestone 4, Web Vault): minimal admin UI over
// lib/api/organizations. Confirmed memberships come from
// profile.organizations; Invited/Accepted ones are discovered through the
// organizations list (profile/sync omit them for official-client
// compatibility). Organization data (collection names, shared items) is
// decrypted in the browser with the unwrapped organization key.

interface OrganizationsPageProps {
  authedFetch: AuthedFetch;
  session: SessionState | null;
  profile: Profile | null;
  ciphers: Cipher[];
  onNotify: (type: 'success' | 'error' | 'warning', text: string) => void;
  onRefreshVault: () => Promise<void>;
}

// OrganizationUserStatus / OrganizationUserType (see ProfileOrganization).
const STATUS_INVITED = 0;
const STATUS_ACCEPTED = 1;
const STATUS_CONFIRMED = 2;
const STATUS_REVOKED = -1;
const TYPE_OWNER = 0;
const TYPE_ADMIN = 1;
const TYPE_USER = 2;
const TYPE_MANAGER = 3;

type AssignmentDraft = Record<string, { readOnly: boolean; hidePasswords: boolean; manage: boolean }>;

function errorText(error: unknown): string {
  return error instanceof Error && error.message ? error.message : t('txt_org_load_failed');
}

export default function OrganizationsPage(props: OrganizationsPageProps) {
  const [summaries, setSummaries] = useState<OrganizationSummary[]>([]);
  // profile.organizations carries Confirmed memberships only (official
  // clients crash on a null organization key); Invited/Accepted memberships
  // are discovered through the summaries list, which carries status/type.
  const organizations = useMemo<ProfileOrganization[]>(() => {
    const confirmed = props.profile?.organizations || [];
    const seen = new Set(confirmed.map((org) => org.id));
    const pending = summaries
      .filter((summary) => !seen.has(summary.id) && summary.status != null)
      .map<ProfileOrganization>((summary) => ({
        id: summary.id,
        name: summary.name,
        status: summary.status as number,
        type: summary.type ?? TYPE_USER,
        enabled: false,
        key: null,
      }));
    return [...confirmed, ...pending];
  }, [props.profile?.organizations, summaries]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const [orgKey, setOrgKey] = useState<OrganizationKeyParts | null>(null);
  const [orgKeyUnavailable, setOrgKeyUnavailable] = useState(false);
  const [members, setMembers] = useState<OrganizationMember[] | null>(null);
  const [collections, setCollections] = useState<OrganizationCollection[]>([]);
  const [loadingDetail, setLoadingDetail] = useState(false);

  // Create-organization form.
  const [createName, setCreateName] = useState('');
  const [createBillingEmail, setCreateBillingEmail] = useState('');
  const [createCollectionName, setCreateCollectionName] = useState('');

  // Selected-organization forms.
  const [editName, setEditName] = useState('');
  const [editBillingEmail, setEditBillingEmail] = useState('');
  const [deletePassword, setDeletePassword] = useState('');

  // Invite form.
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteType, setInviteType] = useState(TYPE_USER);
  const [inviteAccessAll, setInviteAccessAll] = useState(false);

  // Collection forms.
  const [newCollectionName, setNewCollectionName] = useState('');
  const [renamingCollectionId, setRenamingCollectionId] = useState<string | null>(null);
  const [renameCollectionName, setRenameCollectionName] = useState('');
  const [assignCollectionId, setAssignCollectionId] = useState<string | null>(null);
  const [assignmentDraft, setAssignmentDraft] = useState<AssignmentDraft>({});

  // Share form.
  const [shareCipherId, setShareCipherId] = useState('');
  const [shareCollectionIds, setShareCollectionIds] = useState<string[]>([]);

  const pendingSelectRef = useRef<string | null>(null);
  const loadTokenRef = useRef(0);

  const selected = organizations.find((org) => org.id === selectedId) || null;
  const summary = summaries.find((org) => org.id === selectedId) || null;
  const isConfirmed = selected?.status === STATUS_CONFIRMED;
  const isOwner = isConfirmed && selected?.type === TYPE_OWNER;
  const isAdmin = isConfirmed && (selected?.type === TYPE_OWNER || selected?.type === TYPE_ADMIN);

  const personalCiphers = useMemo(
    () => props.ciphers.filter((cipher) => !cipher.organizationId && !cipher.deletedDate && cipher.decName),
    [props.ciphers]
  );
  const organizationCiphers = useMemo(
    () =>
      selectedId
        ? props.ciphers.filter((cipher) => cipher.organizationId === selectedId && !cipher.deletedDate)
        : [],
    [props.ciphers, selectedId]
  );

  const roleText = (type: number): string => {
    if (type === TYPE_OWNER) return t('txt_org_role_owner');
    if (type === TYPE_ADMIN) return t('txt_role_admin');
    if (type === TYPE_MANAGER) return t('txt_org_role_manager');
    return t('txt_role_user');
  };

  const statusText = (status: number): string => {
    if (status === STATUS_INVITED) return t('txt_org_status_invited');
    if (status === STATUS_ACCEPTED) return t('txt_org_status_accepted');
    if (status === STATUS_CONFIRMED) return t('txt_org_status_confirmed');
    if (status === STATUS_REVOKED) return t('txt_org_status_revoked');
    return t('txt_dash');
  };

  async function run(action: string, fn: () => Promise<void>, successText?: string): Promise<void> {
    if (busy) return;
    setBusy(action);
    try {
      await fn();
      if (successText) props.onNotify('success', successText);
    } catch (error) {
      props.onNotify('error', errorText(error));
    } finally {
      setBusy(null);
    }
  }

  async function reloadSummaries(notifyOnError = false): Promise<void> {
    try {
      setSummaries(await listOrganizations(props.authedFetch));
    } catch (error) {
      if (notifyOnError) props.onNotify('error', errorText(error));
    }
  }

  // Unwrap the selected organization's key and load its members/collections.
  // Member listing is Owner/Admin-only on the server, so non-admins skip it
  // (members stays null) instead of surfacing a 403.
  async function loadSelectedDetail(org: ProfileOrganization | null): Promise<void> {
    const token = ++loadTokenRef.current;
    setOrgKey(null);
    setOrgKeyUnavailable(false);
    setMembers(null);
    setCollections([]);
    setAssignCollectionId(null);
    setRenamingCollectionId(null);
    setShareCipherId('');
    setShareCollectionIds([]);
    if (!org || org.status !== STATUS_CONFIRMED) return;

    setLoadingDetail(true);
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
      setOrgKey(unwrapped);
      setOrgKeyUnavailable(!unwrapped);

      const admin = org.type === TYPE_OWNER || org.type === TYPE_ADMIN;
      const [collectionsResult, membersResult] = await Promise.allSettled([
        listOrganizationCollections(props.authedFetch, org.id),
        admin ? listOrganizationMembers(props.authedFetch, org.id) : Promise.resolve(null),
      ]);
      if (token !== loadTokenRef.current) return;

      if (membersResult.status === 'fulfilled') {
        setMembers(membersResult.value);
      } else {
        setMembers(null);
        props.onNotify('error', errorText(membersResult.reason));
      }

      if (collectionsResult.status === 'fulfilled') {
        const rows = collectionsResult.value;
        if (unwrapped) {
          await Promise.all(
            rows.map(async (collection) => {
              try {
                collection.decName = await decryptOrganizationText(collection.name, unwrapped);
              } catch {
                collection.decName = '';
              }
            })
          );
        }
        if (token !== loadTokenRef.current) return;
        setCollections(rows);
      } else {
        props.onNotify('error', errorText(collectionsResult.reason));
      }
    } finally {
      if (token === loadTokenRef.current) setLoadingDetail(false);
    }
  }

  // Auto-select the first confirmed organization (or the first overall), and
  // honor a pending selection from a just-created organization once it shows
  // up in profile.organizations after the vault refresh.
  const organizationIdsKey = organizations.map((org) => org.id).join(',');
  useEffect(() => {
    if (pendingSelectRef.current && organizations.some((org) => org.id === pendingSelectRef.current)) {
      setSelectedId(pendingSelectRef.current);
      pendingSelectRef.current = null;
      return;
    }
    if (selectedId && organizations.some((org) => org.id === selectedId)) return;
    if (pendingSelectRef.current && selectedId === pendingSelectRef.current) return;
    const first = organizations.find((org) => org.status === STATUS_CONFIRMED) || organizations[0];
    setSelectedId(first ? first.id : null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [organizationIdsKey]);

  useEffect(() => {
    void reloadSummaries();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!createBillingEmail && props.profile?.email) setCreateBillingEmail(props.profile.email);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.profile?.email]);

  useEffect(() => {
    setEditName(summary?.name ?? selected?.name ?? '');
    setEditBillingEmail(summary?.billingEmail ?? '');
    setDeletePassword('');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId, summary?.name, summary?.billingEmail]);

  useEffect(() => {
    void loadSelectedDetail(selected);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    selectedId,
    selected?.status,
    selected?.type,
    selected?.key,
    props.profile?.privateKey,
    props.session?.symEncKey,
    props.session?.symMacKey,
  ]);

  const refreshAll = async (): Promise<void> => {
    await props.onRefreshVault();
    await reloadSummaries(true);
    if (selected) await loadSelectedDetail(selected);
  };

  const handleCreateOrganization = (): void => {
    void run('create-org', async () => {
      const publicKey = props.profile?.publicKey;
      if (!publicKey) throw new Error(t('txt_org_key_unavailable'));
      const material = await generateOrganizationMaterial(publicKey, createCollectionName.trim());
      const created = await createOrganization(props.authedFetch, {
        name: createName.trim(),
        billingEmail: createBillingEmail.trim() || undefined,
        key: material.key,
        keys: { publicKey: material.publicKey, encryptedPrivateKey: material.encryptedPrivateKey },
        collectionName: material.collectionName,
      });
      pendingSelectRef.current = created.id;
      setSelectedId(created.id);
      setCreateName('');
      setCreateCollectionName('');
      await props.onRefreshVault();
      await reloadSummaries();
    }, t('txt_org_saved'));
  };

  const handleAccept = (org: ProfileOrganization): void => {
    void run(`accept-${org.id}`, async () => {
      await acceptOrganization(props.authedFetch, org.id);
      setSelectedId(org.id);
      await props.onRefreshVault();
      await reloadSummaries();
    }, t('txt_org_saved'));
  };

  const handleUpdateOrganization = (): void => {
    if (!selected) return;
    void run('update-org', async () => {
      await updateOrganization(props.authedFetch, selected.id, {
        name: editName.trim(),
        billingEmail: editBillingEmail.trim() || null,
      });
      await props.onRefreshVault();
      await reloadSummaries();
    }, t('txt_org_saved'));
  };

  const handleDeleteOrganization = (): void => {
    if (!selected || !props.profile?.email) return;
    void run('delete-org', async () => {
      // deriveLoginHash reads the real KDF iteration count from prelogin;
      // the fallback only applies if the server omits it.
      const derived = await deriveLoginHash(props.profile!.email, deletePassword, 600000);
      await deleteOrganization(props.authedFetch, selected.id, derived.hash);
      setDeletePassword('');
      setSelectedId(null);
      await props.onRefreshVault();
      await reloadSummaries();
    }, t('txt_org_saved'));
  };

  const handleInvite = (): void => {
    if (!selected) return;
    const emails = inviteEmail
      .split(/[,;\s]+/)
      .map((email) => email.trim())
      .filter(Boolean);
    if (!emails.length) return;
    void run('invite', async () => {
      await inviteOrganizationMembers(props.authedFetch, selected.id, {
        emails,
        type: inviteType,
        accessAll: inviteAccessAll,
        collections: [],
      });
      setInviteEmail('');
      await loadSelectedDetail(selected);
    }, t('txt_org_saved'));
  };

  const handleConfirmMember = (member: OrganizationMember): void => {
    if (!selected) return;
    void run(`confirm-${member.id}`, async () => {
      if (!orgKey) throw new Error(t('txt_org_key_unavailable'));
      const memberPublicKey = await getOrganizationMemberPublicKey(props.authedFetch, selected.id, member.id);
      const wrappedKey = await encryptOrganizationKeyForMember(orgKey, memberPublicKey);
      await confirmOrganizationMember(props.authedFetch, selected.id, member.id, wrappedKey);
      await loadSelectedDetail(selected);
    }, t('txt_org_saved'));
  };

  const handleUpdateMember = (
    member: OrganizationMember,
    patch: { type?: number; accessAll?: boolean }
  ): void => {
    if (!selected) return;
    void run(`member-${member.id}`, async () => {
      await updateOrganizationMember(props.authedFetch, selected.id, member.id, {
        type: patch.type ?? member.type,
        accessAll: patch.accessAll ?? member.accessAll,
        collections: member.collections,
      });
      await loadSelectedDetail(selected);
    }, t('txt_org_saved'));
  };

  const handleMemberAction = (
    member: OrganizationMember,
    action: 'delete' | 'revoke' | 'restore'
  ): void => {
    if (!selected) return;
    void run(`${action}-${member.id}`, async () => {
      if (action === 'delete') await deleteOrganizationMember(props.authedFetch, selected.id, member.id);
      if (action === 'revoke') await revokeOrganizationMember(props.authedFetch, selected.id, member.id);
      if (action === 'restore') await restoreOrganizationMember(props.authedFetch, selected.id, member.id);
      await loadSelectedDetail(selected);
    }, t('txt_org_saved'));
  };

  const handleCreateCollection = (): void => {
    if (!selected) return;
    void run('create-collection', async () => {
      if (!orgKey) throw new Error(t('txt_org_key_unavailable'));
      const encryptedName = await encryptOrganizationText(newCollectionName.trim(), orgKey);
      await createOrganizationCollection(props.authedFetch, selected.id, { name: encryptedName, users: [] });
      setNewCollectionName('');
      await loadSelectedDetail(selected);
      await props.onRefreshVault();
    }, t('txt_org_saved'));
  };

  const handleRenameCollection = (collection: OrganizationCollection): void => {
    if (!selected) return;
    void run(`rename-collection-${collection.id}`, async () => {
      if (!orgKey) throw new Error(t('txt_org_key_unavailable'));
      const encryptedName = await encryptOrganizationText(renameCollectionName.trim(), orgKey);
      await updateOrganizationCollection(props.authedFetch, selected.id, collection.id, { name: encryptedName });
      setRenamingCollectionId(null);
      await loadSelectedDetail(selected);
      await props.onRefreshVault();
    }, t('txt_org_saved'));
  };

  const handleDeleteCollection = (collection: OrganizationCollection): void => {
    if (!selected) return;
    void run(`delete-collection-${collection.id}`, async () => {
      await deleteOrganizationCollection(props.authedFetch, selected.id, collection.id);
      await loadSelectedDetail(selected);
      await props.onRefreshVault();
    }, t('txt_org_saved'));
  };

  const handleOpenAssignment = (collection: OrganizationCollection): void => {
    if (!selected || !members) return;
    void run(`assign-open-${collection.id}`, async () => {
      const details = await getOrganizationCollectionDetails(props.authedFetch, selected.id, collection.id);
      const draft: AssignmentDraft = {};
      for (const user of details.users) {
        draft[user.id] = { readOnly: user.readOnly, hidePasswords: user.hidePasswords, manage: user.manage };
      }
      setAssignmentDraft(draft);
      setAssignCollectionId(collection.id);
    });
  };

  const handleSaveAssignment = (): void => {
    if (!selected || !assignCollectionId) return;
    void run('assign-save', async () => {
      const users: CollectionAccessInput[] = Object.entries(assignmentDraft).map(([id, access]) => ({
        id,
        readOnly: access.readOnly,
        hidePasswords: access.hidePasswords,
        manage: access.manage,
      }));
      await updateOrganizationCollection(props.authedFetch, selected.id, assignCollectionId, { users });
      setAssignCollectionId(null);
      await loadSelectedDetail(selected);
      await props.onRefreshVault();
    }, t('txt_org_saved'));
  };

  const handleShare = (): void => {
    if (!selected) return;
    const cipher = personalCiphers.find((item) => item.id === shareCipherId);
    if (!cipher || !shareCollectionIds.length) return;
    void run('share', async () => {
      if (!orgKey) throw new Error(t('txt_org_key_unavailable'));
      await shareCipherToOrganization(props.authedFetch, cipher, selected.id, shareCollectionIds, orgKey);
      setShareCipherId('');
      setShareCollectionIds([]);
      await props.onRefreshVault();
    }, t('txt_org_saved'));
  };

  const isSelfMember = (member: OrganizationMember): boolean =>
    (!!member.userId && member.userId === props.profile?.id) ||
    (!!props.profile?.email && member.email.toLowerCase() === props.profile.email.toLowerCase());

  const roleOptions = (includeOwner: boolean) => (
    <>
      {includeOwner && <option value={TYPE_OWNER}>{t('txt_org_role_owner')}</option>}
      <option value={TYPE_ADMIN}>{t('txt_role_admin')}</option>
      <option value={TYPE_USER}>{t('txt_role_user')}</option>
      <option value={TYPE_MANAGER}>{t('txt_org_role_manager')}</option>
    </>
  );

  return (
    <div className="stack">
      <section className="card">
        <div className="section-head">
          <h3>{t('txt_organizations')}</h3>
          <button
            type="button"
            className="btn btn-secondary small"
            disabled={!!busy || loadingDetail}
            onClick={() => void run('refresh', refreshAll)}
          >
            <RefreshCw size={14} className="btn-icon" /> {t('txt_refresh')}
          </button>
        </div>
        {!organizations.length ? (
          <div className="empty empty-comfortable">{t('txt_org_no_organizations')}</div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>{t('txt_org_name')}</th>
                <th>{t('txt_role')}</th>
                <th>{t('txt_status')}</th>
                <th>{t('txt_actions')}</th>
              </tr>
            </thead>
            <tbody>
              {organizations.map((org) => (
                <tr key={org.id}>
                  <td data-label={t('txt_org_name')}>{org.name}</td>
                  <td data-label={t('txt_role')}>{roleText(org.type)}</td>
                  <td data-label={t('txt_status')}>{statusText(org.status)}</td>
                  <td data-label={t('txt_actions')}>
                    <div className="actions">
                      <button
                        type="button"
                        className="btn btn-secondary small"
                        disabled={org.id === selectedId}
                        onClick={() => setSelectedId(org.id)}
                      >
                        {t('txt_select')}
                      </button>
                      {org.status === STATUS_INVITED && (
                        <button
                          type="button"
                          className="btn btn-primary small"
                          disabled={!!busy}
                          onClick={() => handleAccept(org)}
                        >
                          {t('txt_org_accept_invite')}
                        </button>
                      )}
                      {org.status === STATUS_ACCEPTED && (
                        <span className="muted-inline">{t('txt_org_waiting_confirm')}</span>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="card">
        <div className="section-head">
          <h3>{t('txt_org_create')}</h3>
        </div>
        <div className="stack">
          <label className="field">
            <span>{t('txt_org_name')}</span>
            <input
              className="input"
              value={createName}
              onInput={(e) => setCreateName((e.currentTarget as HTMLInputElement).value)}
            />
          </label>
          <label className="field">
            <span>{t('txt_org_billing_email')}</span>
            <input
              className="input"
              type="email"
              value={createBillingEmail}
              onInput={(e) => setCreateBillingEmail((e.currentTarget as HTMLInputElement).value)}
            />
          </label>
          <label className="field">
            <span>{t('txt_org_default_collection')}</span>
            <input
              className="input"
              value={createCollectionName}
              onInput={(e) => setCreateCollectionName((e.currentTarget as HTMLInputElement).value)}
            />
          </label>
          {!props.profile?.publicKey && <div className="local-error">{t('txt_org_key_unavailable')}</div>}
          <div className="actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={!!busy || !createName.trim() || !createCollectionName.trim() || !props.profile?.publicKey}
              onClick={handleCreateOrganization}
            >
              <Plus size={14} className="btn-icon" /> {t('txt_org_create')}
            </button>
          </div>
        </div>
      </section>

      {selected && selected.status === STATUS_ACCEPTED && (
        <section className="card">
          <div className="section-head">
            <h3>{selected.name}</h3>
          </div>
          <div className="muted">{t('txt_org_waiting_confirm')}</div>
        </section>
      )}

      {selected && isConfirmed && (
        <>
          <section className="card">
            <div className="section-head">
              <h3>{summary?.name || selected.name}</h3>
              <span className="muted-inline">
                {roleText(selected.type)} · {statusText(selected.status)}
              </span>
            </div>
            {orgKeyUnavailable && <div className="local-error">{t('txt_org_key_unavailable')}</div>}
            {loadingDetail && <div className="muted">{t('txt_loading')}</div>}
            {isAdmin && (
              <div className="stack">
                <label className="field">
                  <span>{t('txt_org_name')}</span>
                  <input
                    className="input"
                    value={editName}
                    onInput={(e) => setEditName((e.currentTarget as HTMLInputElement).value)}
                  />
                </label>
                <label className="field">
                  <span>{t('txt_org_billing_email')}</span>
                  <input
                    className="input"
                    type="email"
                    value={editBillingEmail}
                    onInput={(e) => setEditBillingEmail((e.currentTarget as HTMLInputElement).value)}
                  />
                </label>
                <div className="actions">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!!busy || !editName.trim()}
                    onClick={handleUpdateOrganization}
                  >
                    {t('txt_save')}
                  </button>
                </div>
              </div>
            )}
            {isOwner && (
              <div className="stack">
                <label className="field">
                  <span>{t('txt_org_master_password')}</span>
                  <input
                    className="input"
                    type="password"
                    value={deletePassword}
                    onInput={(e) => setDeletePassword((e.currentTarget as HTMLInputElement).value)}
                  />
                </label>
                <div className="actions">
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={!!busy || !deletePassword}
                    onClick={handleDeleteOrganization}
                  >
                    <Trash2 size={14} className="btn-icon" /> {t('txt_org_delete')}
                  </button>
                </div>
              </div>
            )}
          </section>

          {isAdmin && (
            <section className="card">
              <div className="section-head">
                <h3>{t('txt_org_members')}</h3>
              </div>
              <div className="stack">
                <label className="field">
                  <span>{t('txt_org_member_email')}</span>
                  <input
                    className="input"
                    type="email"
                    value={inviteEmail}
                    onInput={(e) => setInviteEmail((e.currentTarget as HTMLInputElement).value)}
                  />
                </label>
                <label className="field">
                  <span>{t('txt_role')}</span>
                  <select
                    className="input"
                    value={inviteType}
                    onInput={(e) => setInviteType(Number((e.currentTarget as HTMLSelectElement).value))}
                  >
                    {roleOptions(!!isOwner)}
                  </select>
                </label>
                <label className="checkbox-inline">
                  <input
                    type="checkbox"
                    checked={inviteAccessAll}
                    onInput={(e) => setInviteAccessAll((e.currentTarget as HTMLInputElement).checked)}
                  />
                  <span>{t('txt_org_access_all')}</span>
                </label>
                <div className="actions">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!!busy || !inviteEmail.trim()}
                    onClick={handleInvite}
                  >
                    <Plus size={14} className="btn-icon" /> {t('txt_org_invite_member')}
                  </button>
                </div>
              </div>
              {members && members.length > 0 ? (
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t('txt_email')}</th>
                      <th>{t('txt_name')}</th>
                      <th>{t('txt_role')}</th>
                      <th>{t('txt_status')}</th>
                      <th>{t('txt_org_access_all')}</th>
                      <th>{t('txt_actions')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {members.map((member) => {
                      const self = isSelfMember(member);
                      const locked = !!busy || self || (!isOwner && member.type === TYPE_OWNER);
                      return (
                        <tr key={member.id}>
                          <td data-label={t('txt_email')}>{member.email}</td>
                          <td data-label={t('txt_name')}>{member.name || t('txt_dash')}</td>
                          <td data-label={t('txt_role')}>
                            <select
                              className="input small"
                              value={member.type}
                              disabled={locked}
                              onInput={(e) =>
                                handleUpdateMember(member, {
                                  type: Number((e.currentTarget as HTMLSelectElement).value),
                                })
                              }
                            >
                              {roleOptions(!!isOwner || member.type === TYPE_OWNER)}
                            </select>
                          </td>
                          <td data-label={t('txt_status')}>{statusText(member.status)}</td>
                          <td data-label={t('txt_org_access_all')}>
                            <input
                              type="checkbox"
                              checked={member.accessAll}
                              disabled={locked}
                              onInput={(e) =>
                                handleUpdateMember(member, {
                                  accessAll: (e.currentTarget as HTMLInputElement).checked,
                                })
                              }
                            />
                          </td>
                          <td data-label={t('txt_actions')}>
                            <div className="actions">
                              {member.status === STATUS_ACCEPTED && (
                                <button
                                  type="button"
                                  className="btn btn-primary small"
                                  disabled={!!busy || !orgKey}
                                  onClick={() => handleConfirmMember(member)}
                                >
                                  {t('txt_org_confirm_member')}
                                </button>
                              )}
                              {member.status === STATUS_CONFIRMED && !self && (
                                <button
                                  type="button"
                                  className="btn btn-secondary small"
                                  disabled={locked}
                                  onClick={() => handleMemberAction(member, 'revoke')}
                                >
                                  {t('txt_org_revoke_member')}
                                </button>
                              )}
                              {member.status === STATUS_REVOKED && (
                                <button
                                  type="button"
                                  className="btn btn-secondary small"
                                  disabled={locked}
                                  onClick={() => handleMemberAction(member, 'restore')}
                                >
                                  {t('txt_org_restore_member')}
                                </button>
                              )}
                              {!self && (
                                <button
                                  type="button"
                                  className="btn btn-danger small"
                                  disabled={locked}
                                  onClick={() => handleMemberAction(member, 'delete')}
                                >
                                  {t('txt_org_remove_member')}
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                !loadingDetail && <div className="empty empty-comfortable">{t('txt_dash')}</div>
              )}
            </section>
          )}

          <section className="card">
            <div className="section-head">
              <h3>{t('txt_org_collections')}</h3>
            </div>
            {isAdmin && (
              <div className="stack">
                <label className="field">
                  <span>{t('txt_org_collection_name')}</span>
                  <input
                    className="input"
                    value={newCollectionName}
                    onInput={(e) => setNewCollectionName((e.currentTarget as HTMLInputElement).value)}
                  />
                </label>
                <div className="actions">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!!busy || !newCollectionName.trim() || !orgKey}
                    onClick={handleCreateCollection}
                  >
                    <Plus size={14} className="btn-icon" /> {t('txt_org_new_collection')}
                  </button>
                </div>
              </div>
            )}
            {!collections.length ? (
              <div className="empty empty-comfortable">{t('txt_dash')}</div>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>{t('txt_org_collection_name')}</th>
                    <th>{t('txt_actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {collections.map((collection) => (
                    <tr key={collection.id}>
                      <td data-label={t('txt_org_collection_name')}>
                        {renamingCollectionId === collection.id ? (
                          <input
                            className="input small"
                            value={renameCollectionName}
                            onInput={(e) => setRenameCollectionName((e.currentTarget as HTMLInputElement).value)}
                          />
                        ) : (
                          collection.decName || t('txt_dash')
                        )}
                      </td>
                      <td data-label={t('txt_actions')}>
                        <div className="actions">
                          {renamingCollectionId === collection.id ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-primary small"
                                disabled={!!busy || !renameCollectionName.trim() || !orgKey}
                                onClick={() => handleRenameCollection(collection)}
                              >
                                {t('txt_save')}
                              </button>
                              <button
                                type="button"
                                className="btn btn-secondary small"
                                disabled={!!busy}
                                onClick={() => setRenamingCollectionId(null)}
                              >
                                {t('txt_cancel')}
                              </button>
                            </>
                          ) : (
                            <>
                              {(isAdmin || collection.manage) && (
                                <button
                                  type="button"
                                  className="btn btn-secondary small"
                                  disabled={!!busy || !orgKey}
                                  onClick={() => {
                                    setRenamingCollectionId(collection.id);
                                    setRenameCollectionName(collection.decName || '');
                                  }}
                                >
                                  {t('txt_edit')}
                                </button>
                              )}
                              {members && (isAdmin || collection.manage) && (
                                <button
                                  type="button"
                                  className="btn btn-secondary small"
                                  disabled={!!busy}
                                  onClick={() => handleOpenAssignment(collection)}
                                >
                                  {t('txt_org_manage')}
                                </button>
                              )}
                              {isAdmin && (
                                <button
                                  type="button"
                                  className="btn btn-danger small"
                                  disabled={!!busy}
                                  onClick={() => handleDeleteCollection(collection)}
                                >
                                  {t('txt_delete')}
                                </button>
                              )}
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {!members && !loadingDetail && (
              <div className="muted">
                {t('txt_org_members')}: {t('txt_org_load_failed')}
              </div>
            )}
            {assignCollectionId && members && (
              <div className="stack">
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t('txt_email')}</th>
                      <th>{t('txt_select')}</th>
                      <th>{t('txt_org_read_only')}</th>
                      <th>{t('txt_org_hide_passwords')}</th>
                      <th>{t('txt_org_manage')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {members.map((member) => {
                      const access = assignmentDraft[member.id];
                      const setAccess = (patch: Partial<{ readOnly: boolean; hidePasswords: boolean; manage: boolean }>) =>
                        setAssignmentDraft((draft) => ({
                          ...draft,
                          [member.id]: {
                            readOnly: access?.readOnly || false,
                            hidePasswords: access?.hidePasswords || false,
                            manage: access?.manage || false,
                            ...patch,
                          },
                        }));
                      return (
                        <tr key={member.id}>
                          <td data-label={t('txt_email')}>{member.email}</td>
                          <td data-label={t('txt_select')}>
                            <input
                              type="checkbox"
                              checked={!!access}
                              onInput={(e) => {
                                const checked = (e.currentTarget as HTMLInputElement).checked;
                                setAssignmentDraft((draft) => {
                                  const next = { ...draft };
                                  if (checked) {
                                    next[member.id] = { readOnly: false, hidePasswords: false, manage: false };
                                  } else {
                                    delete next[member.id];
                                  }
                                  return next;
                                });
                              }}
                            />
                          </td>
                          <td data-label={t('txt_org_read_only')}>
                            <input
                              type="checkbox"
                              checked={!!access?.readOnly}
                              disabled={!access}
                              onInput={(e) => setAccess({ readOnly: (e.currentTarget as HTMLInputElement).checked })}
                            />
                          </td>
                          <td data-label={t('txt_org_hide_passwords')}>
                            <input
                              type="checkbox"
                              checked={!!access?.hidePasswords}
                              disabled={!access}
                              onInput={(e) =>
                                setAccess({ hidePasswords: (e.currentTarget as HTMLInputElement).checked })
                              }
                            />
                          </td>
                          <td data-label={t('txt_org_manage')}>
                            <input
                              type="checkbox"
                              checked={!!access?.manage}
                              disabled={!access}
                              onInput={(e) => setAccess({ manage: (e.currentTarget as HTMLInputElement).checked })}
                            />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                <div className="actions">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!!busy}
                    onClick={handleSaveAssignment}
                  >
                    {t('txt_save')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    disabled={!!busy}
                    onClick={() => setAssignCollectionId(null)}
                  >
                    {t('txt_cancel')}
                  </button>
                </div>
              </div>
            )}
          </section>

          <section className="card">
            <div className="section-head">
              <h3>{t('txt_org_share_item')}</h3>
            </div>
            <div className="stack">
              <label className="field">
                <span>{t('txt_org_select_item')}</span>
                <select
                  className="input"
                  value={shareCipherId}
                  onInput={(e) => setShareCipherId((e.currentTarget as HTMLSelectElement).value)}
                >
                  <option value="">{t('txt_org_select_item')}</option>
                  {personalCiphers.map((cipher) => (
                    <option key={cipher.id} value={cipher.id}>
                      {cipher.decName}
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
                        checked={shareCollectionIds.includes(collection.id)}
                        onInput={(e) => {
                          const checked = (e.currentTarget as HTMLInputElement).checked;
                          setShareCollectionIds((ids) =>
                            checked ? [...ids, collection.id] : ids.filter((id) => id !== collection.id)
                          );
                        }}
                      />
                      <span>{collection.decName || t('txt_dash')}</span>
                    </label>
                  ))}
                </div>
              </label>
              <div className="actions">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!!busy || !orgKey || !shareCipherId || !shareCollectionIds.length}
                  onClick={handleShare}
                >
                  {t('txt_org_share')}
                </button>
              </div>
            </div>
            <div className="section-head">
              <h3>{t('txt_org_shared_items')}</h3>
            </div>
            {!organizationCiphers.length ? (
              <div className="empty empty-comfortable">{t('txt_no_items')}</div>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>{t('txt_name')}</th>
                  </tr>
                </thead>
                <tbody>
                  {organizationCiphers.map((cipher) => (
                    <tr key={cipher.id}>
                      <td data-label={t('txt_name')}>{cipher.decName || t('txt_dash')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </>
      )}
    </div>
  );
}
