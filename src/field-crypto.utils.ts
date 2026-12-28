import * as crypto from 'crypto';
import { createHash, createHmac } from 'crypto';
import { FIELD_CRYPTO_PREFIX, FIELD_CRYPTO_SALT } from './field-crypto.constants';
import { EncryptedFieldRegistry } from './encrypted-field.registry';

export type FieldCryptoValueKind =
  | 'encrypted'
  | 'string'
  | 'number'
  | 'boolean'
  | 'empty'
  | 'other';

const DTO_VALUE_MARK = 'fc:v1:';

export function isEncryptedValue(value: unknown): boolean {
  return typeof value === 'string' && value.startsWith(FIELD_CRYPTO_PREFIX);
}

export function getValueKind(value: unknown): FieldCryptoValueKind {
  if (value === null || value === undefined || value === '') {
    return 'empty';
  }

  if (isEncryptedValue(value)) {
    return 'encrypted';
  }

  if (typeof value === 'string') {
    return 'string';
  }

  if (typeof value === 'number') {
    return 'number';
  }

  if (typeof value === 'boolean') {
    return 'boolean';
  }

  return 'other';
}

export function serializeDtoPlain(plain: unknown): string {
  if (typeof plain === 'number' && Number.isFinite(plain)) {
    return `${DTO_VALUE_MARK}number:${plain}`;
  }

  if (typeof plain === 'boolean') {
    return `${DTO_VALUE_MARK}boolean:${plain}`;
  }

  const text = String(plain);
  if (typeof plain === 'string' && text.startsWith(DTO_VALUE_MARK)) {
    return `${DTO_VALUE_MARK}string:${text}`;
  }

  return text;
}

export function restoreDtoPlain(plain: string): string | number | boolean {
  if (!plain.startsWith(DTO_VALUE_MARK)) {
    return plain;
  }

  const payload = plain.slice(DTO_VALUE_MARK.length);
  if (payload.startsWith('number:')) {
    const restored = Number(payload.slice('number:'.length));
    return Number.isFinite(restored) ? restored : plain;
  }

  if (payload === 'boolean:true') {
    return true;
  }

  if (payload === 'boolean:false') {
    return false;
  }

  if (payload.startsWith('string:')) {
    return payload.slice('string:'.length);
  }

  return plain;
}

export function resolveMasterKey(rawKey?: string): Buffer | null {
  if (!rawKey || !String(rawKey).trim()) {
    return null;
  }

  const trimmed = String(rawKey).trim();

  try {
    const decoded = Buffer.from(trimmed, 'base64');
    if (decoded.length === 32) {
      return decoded;
    }
  } catch (error) {
    // Fall through to utf8 / hash handling.
  }

  const utf8 = Buffer.from(trimmed, 'utf8');
  if (utf8.length === 32) {
    return utf8;
  }

  return createHash('sha256').update(trimmed).digest();
}

export function deriveKey(masterKey: Buffer, info: string): Buffer {
  const hkdfSync = (crypto as any).hkdfSync;
  if (typeof hkdfSync === 'function') {
    return Buffer.from(
      hkdfSync('sha256', masterKey, FIELD_CRYPTO_SALT, info, 32),
    );
  }

  return hkdfSha256Fallback(masterKey, FIELD_CRYPTO_SALT, info, 32);
}

function hkdfSha256Fallback(
  ikm: Buffer,
  salt: string,
  info: string,
  length: number,
): Buffer {
  const saltBuffer = Buffer.from(salt, 'utf8');
  const prk = createHmac('sha256', saltBuffer).update(ikm).digest();
  const infoBuffer = Buffer.from(info, 'utf8');
  const blocks: Buffer[] = [];
  let previous = Buffer.alloc(0);
  let generated = 0;
  let counter = 1;

  while (generated < length) {
    previous = createHmac('sha256', prk)
      .update(previous)
      .update(infoBuffer)
      .update(Buffer.from([counter]))
      .digest();
    blocks.push(previous);
    generated += previous.length;
    counter += 1;
  }

  return Buffer.concat(blocks).slice(0, length);
}

export function getFieldType(fieldName: string): string | null {
  return EncryptedFieldRegistry.getFieldByName(fieldName)?.type || null;
}

export function serializeDob(value: unknown): string | null {
  if (value === null || value === undefined || value === '') {
    return null;
  }

  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }

  if (typeof value === 'number') {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toISOString();
  }

  return String(value);
}

export function restoreDob(value: unknown, originalWasDate: boolean): unknown {
  if (value === null || value === undefined || value === '') {
    return value;
  }

  if (value instanceof Date) {
    return value;
  }

  if (!originalWasDate && typeof value === 'string' && !looksLikeIsoDate(value)) {
    return value;
  }

  const parsed = new Date(String(value));
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }

  return parsed;
}

export function looksLikeIsoDate(value: string): boolean {
  return /^\d{4}-\d{2}-\d{2}/.test(value);
}

export function isDobField(fieldName: string): boolean {
  return EncryptedFieldRegistry.getFieldByName(fieldName)?.type === 'dob';
}

export function isPlainObject(value: unknown): boolean {
  if (value === null || typeof value !== 'object') {
    return false;
  }

  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function shouldPreserveSpecialObject(value: unknown): boolean {
  if (value === null || typeof value !== 'object') {
    return false;
  }

  if (Array.isArray(value) || value instanceof Date) {
    return false;
  }

  if (typeof Buffer !== 'undefined' && Buffer.isBuffer(value)) {
    return true;
  }

  return !isPlainObject(value) && typeof (value as { toJSON?: unknown }).toJSON === 'function';
}

export function clonePlain<T>(value: T): T {
  if (value === null || value === undefined) {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => clonePlain(item)) as any;
  }

  if (value instanceof Date) {
    return new Date(value.getTime()) as any;
  }

  if (shouldPreserveSpecialObject(value)) {
    return value;
  }

  if (typeof value === 'object') {
    const output: any = {};
    for (const key of Object.keys(value as any)) {
      output[key] = clonePlain((value as any)[key]);
    }
    return output;
  }

  return value;
}
