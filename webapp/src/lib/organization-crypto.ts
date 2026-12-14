import {
  base64ToBytes,
  bytesToBase64,
  decryptBw,
  encryptBw,
  requireWebCrypto,
  toBufferSource,
} from './crypto';

// Organization key material (milestone 4, Web Vault).
//
// An organization has a 64-byte symmetric key (32-byte AES enc + 32-byte HMAC
// mac, same layout as a user key) and an RSA-OAEP 2048/SHA-1 key pair. The
// symmetric key is wrapped for each confirmed member with that member's
// public key as an EncString `4.<b64>` (Rsa2048_OaepSha1_B64, same convention
// as encryptSessionUserKeyForAuthRequest in lib/api/auth-requests.ts). The
// organization private key (pkcs8) and collection names are encrypted with
// the organization symmetric key via encryptBw (type 2). The server only ever
// sees ciphertext.

export interface OrganizationKeyParts {
  enc: Uint8Array;
  mac: Uint8Array;
}

function assertKeyParts(orgKey: OrganizationKeyParts): void {
  if (orgKey.enc.length !== 32 || orgKey.mac.length !== 32) {
    throw new Error('Organization key must be 32-byte enc + 32-byte mac');
  }
}

async function importRsaPublicKey(publicKeyB64: string): Promise<CryptoKey> {
  const trimmed = String(publicKeyB64 || '').trim();
  if (!trimmed) throw new Error('Public key is required');
  return requireWebCrypto().subtle.importKey(
    'spki',
    toBufferSource(base64ToBytes(trimmed)),
    { name: 'RSA-OAEP', hash: 'SHA-1' },
    false,
    ['encrypt']
  );
}

export async function encryptOrganizationKeyForMember(
  orgKey: OrganizationKeyParts,
  memberPublicKeyB64: string
): Promise<string> {
  assertKeyParts(orgKey);
  const keyBytes = new Uint8Array(64);
  keyBytes.set(orgKey.enc, 0);
  keyBytes.set(orgKey.mac, 32);
  const publicKey = await importRsaPublicKey(memberPublicKeyB64);
  const encryptedBytes = new Uint8Array(
    await requireWebCrypto().subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, toBufferSource(keyBytes))
  );
  return `4.${bytesToBase64(encryptedBytes)}`;
}

export async function generateOrganizationMaterial(
  ownerPublicKeyB64: string,
  defaultCollectionName: string
): Promise<{
  key: string;
  publicKey: string;
  encryptedPrivateKey: string;
  collectionName: string;
  orgKey: OrganizationKeyParts;
}> {
  const subtle = requireWebCrypto().subtle;

  const keyBytes = requireWebCrypto().getRandomValues(new Uint8Array(64));
  const orgKey: OrganizationKeyParts = {
    enc: keyBytes.slice(0, 32),
    mac: keyBytes.slice(32, 64),
  };

  const keyPair = await subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-1',
    },
    true,
    ['encrypt', 'decrypt']
  );
  const publicKeyBytes = new Uint8Array(await subtle.exportKey('spki', keyPair.publicKey));
  const privateKeyBytes = new Uint8Array(await subtle.exportKey('pkcs8', keyPair.privateKey));

  const [key, encryptedPrivateKey, collectionName] = await Promise.all([
    encryptOrganizationKeyForMember(orgKey, ownerPublicKeyB64),
    encryptBw(privateKeyBytes, orgKey.enc, orgKey.mac),
    encryptOrganizationText(defaultCollectionName, orgKey),
  ]);

  return {
    key,
    publicKey: bytesToBase64(publicKeyBytes),
    encryptedPrivateKey,
    collectionName,
    orgKey,
  };
}

export async function unwrapOrganizationKey(
  encryptedKey: string,
  profilePrivateKeyEnc: string,
  userEnc: Uint8Array,
  userMac: Uint8Array
): Promise<OrganizationKeyParts> {
  const trimmed = String(encryptedKey || '').trim();
  const match = trimmed.match(/^([34])\.(.+)$/);
  if (!match) throw new Error('Unsupported organization key format');
  const encType = Number(match[1]);
  const cipherBytes = base64ToBytes(match[2].split('|')[0]);

  const privateKeyBytes = await decryptBw(profilePrivateKeyEnc, userEnc, userMac);
  const subtle = requireWebCrypto().subtle;

  // Type 4 is RSA-OAEP/SHA-1. Type 3 is nominally RSA-OAEP/SHA-256 in
  // Bitwarden's EncString table, but some clients emit it with SHA-1, so try
  // SHA-1 first and fall back to SHA-256 for type 3.
  const hashes: Array<'SHA-1' | 'SHA-256'> = encType === 3 ? ['SHA-1', 'SHA-256'] : ['SHA-1'];
  let lastError: unknown = null;
  for (const hash of hashes) {
    try {
      const privateKey = await subtle.importKey(
        'pkcs8',
        toBufferSource(privateKeyBytes),
        { name: 'RSA-OAEP', hash },
        false,
        ['decrypt']
      );
      const plain = new Uint8Array(
        await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, toBufferSource(cipherBytes))
      );
      if (plain.length !== 64) {
        throw new Error(`Organization key must be 64 bytes, got ${plain.length}`);
      }
      return { enc: plain.slice(0, 32), mac: plain.slice(32, 64) };
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Failed to unwrap organization key');
}

export async function encryptOrganizationText(text: string, orgKey: OrganizationKeyParts): Promise<string> {
  assertKeyParts(orgKey);
  return encryptBw(new TextEncoder().encode(text), orgKey.enc, orgKey.mac);
}

export async function decryptOrganizationText(enc: string, orgKey: OrganizationKeyParts): Promise<string> {
  assertKeyParts(orgKey);
  const plain = await decryptBw(enc, orgKey.enc, orgKey.mac);
  return new TextDecoder().decode(plain);
}
