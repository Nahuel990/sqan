import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';

export function newLogKey(): { privateKey: KeyObject; publicKey: KeyObject } {
  return generateKeyPairSync('ed25519');
}

export function sealEntry(privateKey: KeyObject, entry: string): string {
  return sign(null, Buffer.from(entry), privateKey).toString('base64');
}
