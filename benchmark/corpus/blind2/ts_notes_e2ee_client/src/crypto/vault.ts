import { DEVICE_KEY, NOTE_CIPHER, SHARE_WRAP } from './algorithms';

const subtle = globalThis.crypto.subtle;

export async function createDeviceKeys() {
  const agreement = await subtle.generateKey(DEVICE_KEY, false, ['deriveKey']);
  const wrapping = await subtle.generateKey(SHARE_WRAP, true, ['wrapKey', 'unwrapKey']);
  return { agreement, wrapping };
}

export async function deriveNoteKey(own: CryptoKey, peer: CryptoKey): Promise<CryptoKey> {
  return subtle.deriveKey({ name: 'ECDH', public: peer }, own, NOTE_CIPHER, false, ['encrypt', 'decrypt']);
}

export async function wrapForShare(noteKey: CryptoKey, recipient: CryptoKey): Promise<ArrayBuffer> {
  return subtle.wrapKey('raw', noteKey, recipient, { name: 'RSA-OAEP' });
}

export async function encryptNote(key: CryptoKey, text: string) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const body = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text));
  return { iv, body };
}
