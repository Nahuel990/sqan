const { subtle } = globalThis.crypto;

export const WRAP_ALG = {
  name: 'RSA-OAEP',
  modulusLength: 3072,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
};

export async function newRecipient() {
  return subtle.generateKey(WRAP_ALG, true, ['wrapKey', 'unwrapKey']);
}

export async function seal(recipientPublicKey, data) {
  const cek = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, cek, data);
  const wrapped = await subtle.wrapKey('raw', cek, recipientPublicKey, { name: 'RSA-OAEP' });
  return { iv, ct, wrapped };
}

export async function open(recipientPrivateKey, { iv, ct, wrapped }) {
  const cek = await subtle.unwrapKey('raw', wrapped, recipientPrivateKey, WRAP_ALG, { name: 'AES-GCM' }, false, ['decrypt']);
  return subtle.decrypt({ name: 'AES-GCM', iv }, cek, ct);
}
