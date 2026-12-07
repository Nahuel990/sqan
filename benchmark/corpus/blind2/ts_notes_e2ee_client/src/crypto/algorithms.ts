// Algorithm parameters for the notes client. Changing these breaks existing vaults.
export const DEVICE_KEY: EcKeyGenParams = { name: 'ECDH', namedCurve: 'P-256' };

export const SHARE_WRAP: RsaHashedKeyGenParams = {
  name: 'RSA-OAEP',
  modulusLength: 3072,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
};

export const NOTE_CIPHER: AesKeyGenParams = { name: 'AES-GCM', length: 256 };
