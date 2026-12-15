import assert from 'node:assert/strict';
import test from 'node:test';

import { base64ToBytes, bytesToBase64, decryptStr, encryptBw } from '../webapp/src/lib/crypto';
import {
  decryptOrganizationText,
  encryptOrganizationKeyForMember,
  encryptOrganizationText,
  generateOrganizationMaterial,
  unwrapOrganizationKey,
} from '../webapp/src/lib/organization-crypto';
import { decryptSingleCipher } from '../webapp/src/lib/decrypt-cipher';
import { buildCipherPayloadForOrganization } from '../webapp/src/lib/api/vault';
import type { Cipher } from '../webapp/src/lib/types';

async function makeUserKeys() {
  const sym = crypto.getRandomValues(new Uint8Array(64));
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt']
  );
  const publicKey = bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)));
  const privateKeyBytes = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const privateKeyEnc = await encryptBw(privateKeyBytes, sym.slice(0, 32), sym.slice(32, 64));
  return { sym, publicKey, privateKeyEnc };
}

test('organization material wraps the org key for owner and member', async () => {
  const owner = await makeUserKeys();
  const member = await makeUserKeys();

  const material = await generateOrganizationMaterial(owner.publicKey, 'Default collection');
  assert.match(material.key, /^4\./);
  assert.ok(material.publicKey.length > 100);
  assert.match(material.encryptedPrivateKey, /^2\./);
  assert.equal(
    await decryptOrganizationText(material.collectionName, material.orgKey),
    'Default collection'
  );

  const ownerOrgKey = await unwrapOrganizationKey(
    material.key,
    owner.privateKeyEnc,
    owner.sym.slice(0, 32),
    owner.sym.slice(32, 64)
  );
  assert.deepEqual(ownerOrgKey.enc, material.orgKey.enc);
  assert.deepEqual(ownerOrgKey.mac, material.orgKey.mac);

  const memberKeyEnc = await encryptOrganizationKeyForMember(material.orgKey, member.publicKey);
  assert.match(memberKeyEnc, /^4\./);
  const memberOrgKey = await unwrapOrganizationKey(
    memberKeyEnc,
    member.privateKeyEnc,
    member.sym.slice(0, 32),
    member.sym.slice(32, 64)
  );
  assert.deepEqual(memberOrgKey.enc, material.orgKey.enc);
  assert.deepEqual(memberOrgKey.mac, material.orgKey.mac);

  const secret = await encryptOrganizationText('shared secret', memberOrgKey);
  assert.equal(await decryptOrganizationText(secret, ownerOrgKey), 'shared secret');
});

test('shared cipher payload is re-encrypted with the organization key', async () => {
  const owner = await makeUserKeys();
  const material = await generateOrganizationMaterial(owner.publicKey, 'Default');
  const orgId = '11111111-1111-4111-8111-111111111111';

  const personal: Cipher = {
    id: '22222222-2222-4222-8222-222222222222',
    type: 1,
    name: '2.personal',
    decName: 'Shared login',
    decNotes: 'team note',
    login: {
      decUsername: 'alice@example.test',
      decPassword: 'fake-password',
      decTotp: '',
      uris: [{ decUri: 'https://example.test' }],
    },
    fields: [{ type: 0, decName: 'env', decValue: 'prod' }],
  };

  const payload = await buildCipherPayloadForOrganization(personal, material.orgKey);
  assert.equal(payload.key, null);
  assert.equal(payload.folderId, null);
  const login = payload.login as { username: string; password: string };
  assert.equal(await decryptStr(String(payload.name), material.orgKey.enc, material.orgKey.mac), 'Shared login');
  assert.equal(await decryptStr(login.username, material.orgKey.enc, material.orgKey.mac), 'alice@example.test');
  assert.equal(await decryptStr(login.password, material.orgKey.enc, material.orgKey.mac), 'fake-password');
  // The personal user key must not decrypt organization fields.
  await assert.rejects(decryptStr(login.password, owner.sym.slice(0, 32), owner.sym.slice(32, 64)));

  const orgCipher: Cipher = {
    id: personal.id,
    type: 1,
    organizationId: orgId,
    collectionIds: ['33333333-3333-4333-8333-333333333333'],
    name: String(payload.name),
    notes: payload.notes as string,
    login: payload.login as Cipher['login'],
    fields: payload.fields as Cipher['fields'],
  };
  const decrypted = await decryptSingleCipher(
    orgCipher,
    owner.sym.slice(0, 32),
    owner.sym.slice(32, 64),
    { [orgId]: material.orgKey }
  );
  assert.equal(decrypted.decName, 'Shared login');
  assert.equal(decrypted.login?.decUsername, 'alice@example.test');
  assert.equal(decrypted.login?.decPassword, 'fake-password');
  assert.equal(decrypted.fields?.[0]?.decValue, 'prod');
  assert.equal(decrypted.unresolved, false);

  // Without the organization key the same cipher stays unresolved.
  const locked = await decryptSingleCipher(orgCipher, owner.sym.slice(0, 32), owner.sym.slice(32, 64));
  assert.equal(locked.unresolved, true);
  assert.equal(base64ToBytes(bytesToBase64(material.orgKey.enc)).length, 32);
});

test('copy to organization creates a new org item and keeps the original', async () => {
  const { copyCipherToOrganization } = await import('../webapp/src/lib/api/organizations');
  const owner = await makeUserKeys();
  const material = await generateOrganizationMaterial(owner.publicKey, 'Default');
  const orgId = '11111111-1111-4111-8111-111111111111';
  const collectionId = '33333333-3333-4333-8333-333333333333';

  const personal: Cipher = {
    id: '22222222-2222-4222-8222-222222222222',
    type: 1,
    name: '2.personal',
    decName: 'Copied login',
    decNotes: 'team note',
    login: {
      decUsername: 'bob@example.test',
      decPassword: 'fake-password-2',
      decTotp: 'JBSWY3DPEHPK3PXP',
      uris: [{ decUri: 'https://example.test' }],
      fido2Credentials: [{ credentialId: '2.personal-passkey' }],
    },
    fields: [{ type: 1, decName: 'api-key', decValue: 'fake-key' }],
  };

  let captured: { path: string; init?: RequestInit } | null = null;
  const fakeFetch = async (path: string, init?: RequestInit) => {
    captured = { path, init };
    return new Response(JSON.stringify({ id: '44444444-4444-4444-8444-444444444444' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const created = await copyCipherToOrganization(fakeFetch as never, personal, orgId, [collectionId], material.orgKey);
  assert.equal(created.id, '44444444-4444-4444-8444-444444444444');
  assert.ok(captured);
  assert.equal(captured!.path, '/api/ciphers');
  assert.equal(captured!.init?.method, 'POST');
  const body = JSON.parse(String(captured!.init?.body));
  // New item: no source id, targeted at the organization/collection.
  assert.equal(body.id, undefined);
  assert.equal(body.organizationId, orgId);
  assert.deepEqual(body.collectionIds, [collectionId]);
  assert.equal(body.key, null);
  assert.equal(body.folderId, null);
  // Passkeys stay with the personal item; they are not carried over.
  assert.equal(body.login.fido2Credentials, null);
  // Fields (incl. TOTP and custom fields) decrypt with the org key only.
  assert.equal(await decryptStr(body.name, material.orgKey.enc, material.orgKey.mac), 'Copied login');
  assert.equal(await decryptStr(body.login.username, material.orgKey.enc, material.orgKey.mac), 'bob@example.test');
  assert.equal(await decryptStr(body.login.totp, material.orgKey.enc, material.orgKey.mac), 'JBSWY3DPEHPK3PXP');
  assert.equal(await decryptStr(body.fields[0].value, material.orgKey.enc, material.orgKey.mac), 'fake-key');
  await assert.rejects(decryptStr(body.login.password, owner.sym.slice(0, 32), owner.sym.slice(32, 64)));

  // Organization items and items with attachments are refused per item.
  await assert.rejects(
    copyCipherToOrganization(fakeFetch as never, { ...personal, organizationId: orgId }, orgId, [collectionId], material.orgKey)
  );
  await assert.rejects(
    copyCipherToOrganization(
      fakeFetch as never,
      { ...personal, attachments: [{ id: 'a1' }] as Cipher['attachments'] },
      orgId,
      [collectionId],
      material.orgKey
    )
  );
});

test('vault organization filter splits personal and organization items', async () => {
  const { confirmedProfileOrganizations, matchesOrganizationFilter } = await import(
    '../webapp/src/lib/vault-organization-filter'
  );
  const orgId = '33333333-3333-4333-8333-333333333333';
  const otherOrgId = '44444444-4444-4444-8444-444444444444';

  // Personal bucket (null) keeps only items without an organizationId.
  assert.equal(matchesOrganizationFilter({ organizationId: null }, null), true);
  assert.equal(matchesOrganizationFilter({}, null), true);
  assert.equal(matchesOrganizationFilter({ organizationId: '' }, null), true);
  assert.equal(matchesOrganizationFilter({ organizationId: orgId }, null), false);

  // A concrete organization keeps only that organization's items.
  assert.equal(matchesOrganizationFilter({ organizationId: orgId }, orgId), true);
  assert.equal(matchesOrganizationFilter({ organizationId: otherOrgId }, orgId), false);
  assert.equal(matchesOrganizationFilter({ organizationId: null }, orgId), false);
  assert.equal(matchesOrganizationFilter({}, orgId), false);

  // Only Confirmed memberships (status 2) are offered as filter options;
  // Invited/Accepted/Revoked ones never reach the filter list.
  const offered = confirmedProfileOrganizations([
    { id: orgId, name: 'Confirmed org', status: 2, type: 2 },
    { id: otherOrgId, name: 'Accepted org', status: 1, type: 2 },
    { id: '55555555-5555-4555-8555-555555555555', name: 'Invited org', status: 0, type: 2 },
    { id: '66666666-6666-4666-8666-666666666666', name: 'Revoked org', status: -1, type: 2 },
  ]);
  assert.deepEqual(offered.map((org) => org.id), [orgId]);
  assert.deepEqual(confirmedProfileOrganizations(undefined), []);
  assert.deepEqual(confirmedProfileOrganizations(null), []);
  assert.deepEqual(confirmedProfileOrganizations([]), []);
});

test('vault collection filter matches only items in the selected collection', async () => {
  const { collectionDisplayName, collectionsForOrganization, matchesCollectionFilter } = await import(
    '../webapp/src/lib/vault-organization-filter'
  );
  const orgId = '33333333-3333-4333-8333-333333333333';
  const otherOrgId = '44444444-4444-4444-8444-444444444444';
  const collectionId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const otherCollectionId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

  // In the organization and in the collection: match.
  assert.equal(
    matchesCollectionFilter({ organizationId: orgId, collectionIds: [otherCollectionId, collectionId] }, orgId, collectionId),
    true
  );
  // In the organization but not in the collection: no match.
  assert.equal(
    matchesCollectionFilter({ organizationId: orgId, collectionIds: [otherCollectionId] }, orgId, collectionId),
    false
  );
  // Empty / missing collectionIds never match.
  assert.equal(matchesCollectionFilter({ organizationId: orgId, collectionIds: [] }, orgId, collectionId), false);
  assert.equal(matchesCollectionFilter({ organizationId: orgId, collectionIds: null }, orgId, collectionId), false);
  assert.equal(matchesCollectionFilter({ organizationId: orgId }, orgId, collectionId), false);
  // Personal items and other organizations' items never match, even with the id listed.
  assert.equal(matchesCollectionFilter({ organizationId: null, collectionIds: [collectionId] }, orgId, collectionId), false);
  assert.equal(matchesCollectionFilter({ organizationId: otherOrgId, collectionIds: [collectionId] }, orgId, collectionId), false);

  // Collections are grouped per organization and sorted by display name.
  const collections = [
    { id: otherCollectionId, organizationId: orgId, name: 'enc-b', decName: 'Beta' },
    { id: collectionId, organizationId: orgId, name: 'enc-a', decName: 'Alpha' },
    { id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', organizationId: otherOrgId, name: 'enc-c', decName: 'Gamma' },
  ];
  assert.deepEqual(
    collectionsForOrganization(collections, orgId).map((collection) => collection.id),
    [collectionId, otherCollectionId]
  );
  assert.deepEqual(collectionsForOrganization(collections, 'no-such-org'), []);
  assert.deepEqual(collectionsForOrganization(undefined, orgId), []);
  assert.equal(collectionDisplayName({ id: collectionId, name: 'enc-a', decName: 'Alpha' }), 'Alpha');
  assert.equal(collectionDisplayName({ id: collectionId, name: 'enc-a' }), 'enc-a');
  assert.equal(collectionDisplayName({ id: collectionId, name: '' }), collectionId);
});
