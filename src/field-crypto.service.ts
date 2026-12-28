import { Injectable, Logger, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'crypto';
import { aesInfoForType, FIELD_CRYPTO_PREFIX, hmacInfoForType } from './field-crypto.constants';
import {
  EncryptedFieldMeta,
  EncryptedFieldRegistry,
} from './encrypted-field.registry';
import {
  decryptErrorMessage,
  FieldCryptoError,
  malformedCiphertextMessage,
  requireFieldType,
  requireTypeMatchesColumn,
} from './field-crypto.errors';
import {
  deriveKey,
  FieldCryptoValueKind,
  getValueKind,
  isEncryptedValue,
  looksLikeIsoDate,
  resolveMasterKey,
  restoreDob,
  restoreDtoPlain,
  serializeDob,
  serializeDtoPlain,
  shouldPreserveSpecialObject,
} from './field-crypto.utils';

const IV_LENGTH = 12;
const TAG_LENGTH = 16;

@Injectable()
export class FieldCryptoService {
  private static defaultService: FieldCryptoService | null = null;
  private readonly logger = new Logger(FieldCryptoService.name);
  private readonly enabled: boolean;
  private readonly masterKey: Buffer | null;
  private readonly aesKeys = new Map<string, Buffer>();
  private readonly hmacKeys = new Map<string, Buffer>();

  constructor(@Optional() configService?: ConfigService) {
    const rawKey =
      configService?.get<string>('FIELD_ENCRYPTION_KEY') ||
      process.env.FIELD_ENCRYPTION_KEY;
    this.masterKey = resolveMasterKey(rawKey);
    this.enabled = Boolean(this.masterKey);

    if (!this.enabled) {
      this.logger.warn(
        'FIELD_ENCRYPTION_KEY is not set. Field encryption is disabled.',
      );
    }

    FieldCryptoService.defaultService = this;
  }

  public static encryptValue(plain: string, type?: string): string;
  public static encryptValue(plain: number, type?: string): string | number;
  public static encryptValue(plain: boolean, type?: string): string | boolean;
  public static encryptValue(plain: null, type?: string): null;
  public static encryptValue(plain: undefined, type?: string): undefined;
  public static encryptValue(plain: unknown, type?: string): unknown;
  public static encryptValue(plain: unknown, type?: string): unknown {
    return FieldCryptoService.getDefaultService().encryptValue(plain, type);
  }

  public static decryptValue(value: string, type?: string): string | number | boolean;
  public static decryptValue(value: number, type?: string): number;
  public static decryptValue(value: boolean, type?: string): boolean;
  public static decryptValue(value: null, type?: string): null;
  public static decryptValue(value: undefined, type?: string): undefined;
  public static decryptValue(value: unknown, type?: string): unknown;
  public static decryptValue(value: unknown, type?: string): unknown {
    return FieldCryptoService.getDefaultService().decryptValue(value, type);
  }

  public static getValueKind(value: unknown): FieldCryptoValueKind {
    return getValueKind(value);
  }

  public static isEncryptedValue(value: unknown): boolean {
    return isEncryptedValue(value);
  }

  private static getDefaultService(): FieldCryptoService {
    if (!FieldCryptoService.defaultService) {
      FieldCryptoService.defaultService = new FieldCryptoService();
    }
    return FieldCryptoService.defaultService;
  }

  public isEnabled(): boolean {
    return this.enabled;
  }

  public isEncrypted(value: unknown): boolean {
    return isEncryptedValue(value);
  }

  public getValueKind(value: unknown): FieldCryptoValueKind {
    return getValueKind(value);
  }

  public encryptValue(plain: string, type?: string): string;
  public encryptValue(plain: number, type?: string): string | number;
  public encryptValue(plain: boolean, type?: string): string | boolean;
  public encryptValue(plain: null, type?: string): null;
  public encryptValue(plain: undefined, type?: string): undefined;
  public encryptValue(plain: unknown, type?: string): unknown;
  public encryptValue(plain: unknown, type?: string): unknown {
    if (!this.enabled || plain === null || plain === undefined || plain === '') {
      return plain;
    }

    if (isEncryptedValue(plain)) {
      return plain;
    }

    return this.sealPlaintext(serializeDtoPlain(plain), this.keyForOptionalType(type));
  }

  public decryptValue(value: string, type?: string): string | number | boolean;
  public decryptValue(value: number, type?: string): number;
  public decryptValue(value: boolean, type?: string): boolean;
  public decryptValue(value: null, type?: string): null;
  public decryptValue(value: undefined, type?: string): undefined;
  public decryptValue(value: unknown, type?: string): unknown;
  public decryptValue(value: unknown, type?: string): unknown {
    if (!this.enabled || value === null || value === undefined || value === '') {
      return value;
    }

    if (!isEncryptedValue(value)) {
      return value;
    }

    const fieldType = this.optionalFieldType(type);
    try {
      return restoreDtoPlain(
        this.openWithKey(
          value,
          this.keyForOptionalType(fieldType),
          fieldType,
        ),
      );
    } catch (error) {
      if (error instanceof FieldCryptoError) {
        this.logger.error(error.message);
      }
      throw error;
    }
  }

  public encrypt(plain: unknown, type: string, field?: string): unknown {
    const fieldType = requireFieldType(type);
    requireTypeMatchesColumn(fieldType, field);
    if (!this.enabled || plain === null || plain === undefined || plain === '') {
      return plain;
    }

    if (isEncryptedValue(plain)) {
      return plain;
    }

    const serialized = this.serialize(plain, fieldType);
    if (serialized === null) {
      return plain;
    }

    return this.sealPlaintext(serialized, this.aesKey(fieldType));
  }

  public decrypt(
    value: unknown,
    type: string,
    field?: string,
    table?: string,
  ): unknown {
    const fieldType = requireFieldType(type);
    const column = field;
    requireTypeMatchesColumn(fieldType, column);
    if (!this.enabled || value === null || value === undefined || value === '') {
      return value;
    }

    if (value instanceof Date) {
      return value;
    }

    if (!isEncryptedValue(value)) {
      return this.restore(value, fieldType, value instanceof Date);
    }

    try {
      const plain = this.openCiphertext(value, fieldType, column, table);
      return this.restore(plain, fieldType, this.shouldRestoreDate(plain, fieldType));
    } catch (error) {
      if (error instanceof FieldCryptoError) {
        this.logger.error(error.message);
      }
      throw error;
    }
  }

  public tryDecrypt(value: unknown, type: string): unknown | null {
    if (!this.enabled || !isEncryptedValue(value)) {
      return null;
    }

    try {
      const fieldType = requireFieldType(type);
      const plain = this.openCiphertext(value, fieldType);
      return this.restore(plain, fieldType, this.shouldRestoreDate(plain, fieldType));
    } catch (error) {
      return null;
    }
  }

  public hmac(
    plain: unknown,
    type: string,
    field?: string,
    table?: string,
  ): string | null {
    const fieldType = requireFieldType(type);
    requireTypeMatchesColumn(fieldType, field);
    if (!this.enabled || plain === null || plain === undefined || plain === '') {
      return null;
    }

    const normalized = isEncryptedValue(plain)
      ? String(this.decrypt(plain, fieldType, field, table))
      : String(plain);

    return createHmac('sha256', this.hmacKey(fieldType))
      .update(normalized)
      .digest('hex');
  }

  public hmacNid(plain: unknown): string | null {
    return this.hmac(plain, 'nid');
  }

  public encryptRecord<T>(
    record: T,
    fields?: EncryptedFieldMeta[],
    table?: string,
  ): T {
    if (!this.enabled || !record || typeof record !== 'object') {
      return record;
    }

    const target: any = record;
    const encryptedFields = fields || EncryptedFieldRegistry.getAllFields();
    for (const field of encryptedFields) {
      if (!Object.prototype.hasOwnProperty.call(target, field.property)) {
        continue;
      }

      const current = target[field.property];
      if (current === null || current === undefined || current === '') {
        continue;
      }

      target[field.property] = this.encrypt(current, field.type, field.property);
      if (field.hmacField) {
        target[field.hmacField] = this.hmac(
          current,
          field.type,
          field.property,
          table,
        );
      }
    }

    return record;
  }

  public decryptRecord<T>(
    record: T,
    fields?: EncryptedFieldMeta[],
    table?: string,
  ): T {
    if (!this.enabled || !record || typeof record !== 'object') {
      return record;
    }

    const target: any = record;
    const encryptedFields = fields || EncryptedFieldRegistry.getAllFields();
    for (const field of encryptedFields) {
      if (!Object.prototype.hasOwnProperty.call(target, field.property)) {
        continue;
      }

      const current = target[field.property];
      target[field.property] = this.decrypt(
        current,
        field.type,
        field.property,
        table,
      );
    }

    return record;
  }

  public tryDecryptAny(value: unknown): unknown | null {
    if (!this.enabled || !isEncryptedValue(value)) {
      return null;
    }

    const types = new Set<string>(['password', 'nid', 'dob']);
    for (const field of EncryptedFieldRegistry.getAllFields()) {
      if (field.type) {
        types.add(field.type);
      }
    }

    for (const type of types) {
      const decrypted = this.tryDecrypt(value, type);
      if (decrypted !== null) {
        return decrypted;
      }
    }

    return null;
  }

  public decryptDeep(value: any, fields?: string[]): any {
    if (!this.enabled || value === null || value === undefined) {
      return value;
    }

    const allowed = Array.isArray(fields)
      ? new Set(fields.map((field) => String(field)))
      : null;

    return this.walkDecrypt(value, allowed);
  }

  private walkDecrypt(value: any, allowed: Set<string> | null): any {
    if (value === null || value === undefined) {
      return value;
    }

    if (Array.isArray(value)) {
      return value.map((item) => this.walkDecrypt(item, allowed));
    }

    if (value instanceof Date) {
      return value;
    }

    if (shouldPreserveSpecialObject(value)) {
      return value;
    }

    if (typeof value !== 'object') {
      return value;
    }

    const output: any = Array.isArray(value) ? [] : { ...value };
    for (const key of Object.keys(value)) {
      const current = value[key];
      if (shouldPreserveSpecialObject(current)) {
        output[key] = current;
        continue;
      }

      const listed = !allowed || allowed.has(key);
      if (!listed) {
        output[key] =
          current && typeof current === 'object'
            ? this.walkDecrypt(current, allowed)
            : current;
        continue;
      }

      const registered = EncryptedFieldRegistry.getFieldByName(key);

      if (
        registered &&
        (typeof current === 'string' || current instanceof Date)
      ) {
        output[key] = this.decrypt(current, registered.type, key);
        continue;
      }

      if (typeof current === 'string' && isEncryptedValue(current)) {
        const decrypted = this.tryDecryptAny(current);
        output[key] = decrypted === null ? current : decrypted;
        continue;
      }

      output[key] = this.walkDecrypt(current, allowed);
    }

    return output;
  }

  private aesKey(type: string): Buffer {
    const cached = this.aesKeys.get(type);
    if (cached) {
      return cached;
    }

    const derived = deriveKey(this.requireMasterKey(), aesInfoForType(type));
    this.aesKeys.set(type, derived);
    return derived;
  }

  private hmacKey(type: string): Buffer {
    const cached = this.hmacKeys.get(type);
    if (cached) {
      return cached;
    }

    const derived = deriveKey(this.requireMasterKey(), hmacInfoForType(type));
    this.hmacKeys.set(type, derived);
    return derived;
  }

  private serialize(value: unknown, type: string): string | null {
    if (value instanceof Date || type === 'dob') {
      return serializeDob(value);
    }
    return String(value);
  }

  private shouldRestoreDate(value: unknown, type: string): boolean {
    return (
      type === 'dob' ||
      (typeof value === 'string' && looksLikeIsoDate(value))
    );
  }

  private restore(value: unknown, type: string, originalWasDate: boolean): unknown {
    if (type === 'dob' || originalWasDate) {
      return restoreDob(value, originalWasDate || type === 'dob');
    }
    return value;
  }

  private openCiphertext(
    value: unknown,
    type: string,
    field?: string,
    table?: string,
  ): string {
    return this.openWithKey(value, this.aesKey(type), field, table);
  }

  private sealPlaintext(plain: string, key: Buffer): string {
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([
      cipher.update(plain, 'utf8'),
      cipher.final(),
    ]);
    const tag = cipher.getAuthTag();
    return (
      FIELD_CRYPTO_PREFIX + Buffer.concat([iv, tag, ciphertext]).toString('base64')
    );
  }

  private openWithKey(
    value: unknown,
    key: Buffer,
    field?: string,
    table?: string,
  ): string {
    const packed = Buffer.from(
      String(value).slice(FIELD_CRYPTO_PREFIX.length),
      'base64',
    );
    if (packed.length <= IV_LENGTH + TAG_LENGTH) {
      throw this.fail(malformedCiphertextMessage(field, value, table));
    }

    try {
      const iv = packed.slice(0, IV_LENGTH);
      const tag = packed.slice(IV_LENGTH, IV_LENGTH + TAG_LENGTH);
      const ciphertext = packed.slice(IV_LENGTH + TAG_LENGTH);
      const decipher = createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString(
        'utf8',
      );
    } catch (error) {
      if (error instanceof FieldCryptoError) {
        throw error;
      }
      throw this.fail(decryptErrorMessage(field, value, table));
    }
  }

  private optionalFieldType(type?: string): string | undefined {
    if (type === undefined || type === null) {
      return undefined;
    }

    const value = String(type).trim();
    return value ? requireFieldType(value) : undefined;
  }

  private keyForOptionalType(type?: string): Buffer {
    const fieldType = this.optionalFieldType(type);
    return fieldType ? this.aesKey(fieldType) : this.requireMasterKey();
  }

  private requireMasterKey(): Buffer {
    if (!this.masterKey) {
      throw new FieldCryptoError(
        'FIELD_ENCRYPTION_KEY is not set. Field encryption is disabled.',
      );
    }
    return this.masterKey;
  }

  private fail(message: string): FieldCryptoError {
    return new FieldCryptoError(message);
  }
}

export class Crypto {
  public static encryptValue(plain: string, type?: string): string;
  public static encryptValue(plain: number, type?: string): string | number;
  public static encryptValue(plain: boolean, type?: string): string | boolean;
  public static encryptValue(plain: null, type?: string): null;
  public static encryptValue(plain: undefined, type?: string): undefined;
  public static encryptValue(plain: unknown, type?: string): unknown;
  public static encryptValue(plain: unknown, type?: string): unknown {
    return FieldCryptoService.encryptValue(plain, type);
  }

  public static decryptValue(value: string, type?: string): string | number | boolean;
  public static decryptValue(value: number, type?: string): number;
  public static decryptValue(value: boolean, type?: string): boolean;
  public static decryptValue(value: null, type?: string): null;
  public static decryptValue(value: undefined, type?: string): undefined;
  public static decryptValue(value: unknown, type?: string): unknown;
  public static decryptValue(value: unknown, type?: string): unknown {
    return FieldCryptoService.decryptValue(value, type);
  }

  public static getValueKind(value: unknown): FieldCryptoValueKind {
    return getValueKind(value);
  }

  public static isEncryptedValue(value: unknown): boolean {
    return isEncryptedValue(value);
  }
}
