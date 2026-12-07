import { createDeviceKeys, wrapForShare } from './crypto/vault';

export async function enrollDevice(api: string) {
  const keys = await createDeviceKeys();
  const pub = await globalThis.crypto.subtle.exportKey('spki', keys.wrapping.publicKey);
  await fetch(`${api}/devices`, { method: 'POST', body: pub });
  return keys;
}

export async function shareNote(api: string, noteKey: CryptoKey, recipient: CryptoKey, noteId: string) {
  const wrapped = await wrapForShare(noteKey, recipient);
  await fetch(`${api}/notes/${noteId}/shares`, { method: 'POST', body: wrapped });
}
