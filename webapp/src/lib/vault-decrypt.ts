import { base64ToBytes, decryptBw, decryptStr } from './crypto';
import { deriveSendKeyParts, looksLikeCipherString } from './app-support';
import type { Cipher, Folder, Send, VaultCollection } from './types';
import { decryptSingleCipher } from './decrypt-cipher';

export interface DecryptVaultCoreArgs {
  folders: Folder[];
  ciphers: Cipher[];
  collections?: VaultCollection[];
  /** Unwrapped organization keys by organization id (base64 enc/mac halves). */
  organizationKeys?: Record<string, { encB64: string; macB64: string }>;
  symEncKeyB64: string;
  symMacKeyB64: string;
}

export interface DecryptVaultCoreResult {
  folders: Folder[];
  ciphers: Cipher[];
  collections: VaultCollection[];
}

export interface DecryptSendsArgs {
  sends: Send[];
  symEncKeyB64: string;
  symMacKeyB64: string;
  origin: string;
}

async function decryptField(
  value: string | null | undefined,
  enc: Uint8Array,
  mac: Uint8Array
): Promise<string> {
  if (!value || typeof value !== 'string') return '';
  try {
    return await decryptStr(value, enc, mac);
  } catch {
    return looksLikeCipherString(value) ? '' : value;
  }
}

export async function decryptVaultCore(args: DecryptVaultCoreArgs): Promise<DecryptVaultCoreResult> {
  const userEnc = base64ToBytes(args.symEncKeyB64);
  const userMac = base64ToBytes(args.symMacKeyB64);

  const folders = await Promise.all(
    args.folders.map(async (folder) => ({
      ...folder,
      decName: await decryptField(folder.name, userEnc, userMac),
    }))
  );

  const organizationKeys: Record<string, { enc: Uint8Array; mac: Uint8Array }> = {};
  for (const [orgId, parts] of Object.entries(args.organizationKeys || {})) {
    try {
      organizationKeys[orgId] = { enc: base64ToBytes(parts.encB64), mac: base64ToBytes(parts.macB64) };
    } catch {
      // Skip malformed organization key material; those ciphers stay unresolved.
    }
  }

  const ciphers = await Promise.all(
    args.ciphers.map((cipher) => decryptSingleCipher(cipher, userEnc, userMac, organizationKeys))
  );

  const collections = await Promise.all(
    (args.collections || []).map(async (collection) => {
      const orgKey = organizationKeys[collection.organizationId];
      return {
        ...collection,
        decName: orgKey ? await decryptField(collection.name, orgKey.enc, orgKey.mac) : '',
      };
    })
  );

  return { folders, ciphers, collections };
}

export async function decryptSends(args: DecryptSendsArgs): Promise<Send[]> {
  const userEnc = base64ToBytes(args.symEncKeyB64);
  const userMac = base64ToBytes(args.symMacKeyB64);
  return Promise.all(
    args.sends.map(async (send) => {
      const nextSend: Send = { ...send };
      try {
        if (send.key) {
          const sendKeyRaw = await decryptBw(send.key, userEnc, userMac);
          const derived = await deriveSendKeyParts(sendKeyRaw);
          nextSend.decName = await decryptField(send.name || '', derived.enc, derived.mac);
          nextSend.decNotes = await decryptField(send.notes || '', derived.enc, derived.mac);
          nextSend.decText = await decryptField(send.text?.text || '', derived.enc, derived.mac);
          if (send.file?.fileName) {
            const decFileName = await decryptField(send.file.fileName, derived.enc, derived.mac);
            nextSend.file = {
              ...(send.file || {}),
              fileName: decFileName || send.file.fileName,
            };
          }
          nextSend.decShareKey = btoa(String.fromCharCode(...sendKeyRaw))
            .replace(/\+/g, '-')
            .replace(/\//g, '_')
            .replace(/=+$/g, '');
          nextSend.shareUrl = `${args.origin}/#/send/${send.accessId}/${nextSend.decShareKey}`;
        } else {
          nextSend.decName = '';
          nextSend.decNotes = '';
          nextSend.decText = '';
        }
      } catch {
        nextSend.decName = 'Decrypt failed';
      }
      return nextSend;
    })
  );
}
