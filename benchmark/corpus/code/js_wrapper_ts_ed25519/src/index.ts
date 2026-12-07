import { newLogKey, sealEntry } from './crypto/keys.js';

const { privateKey } = newLogKey();

export function append(lines: string[], msg: string): void {
  const entry = `${new Date().toISOString()} ${msg}`;
  lines.push(`${entry} sig=${sealEntry(privateKey, entry)}`);
}
