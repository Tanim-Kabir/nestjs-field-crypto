import { Encrypted } from './encrypted.decorator';
import { EncryptedFieldRegistry } from './encrypted-field.registry';
import { FieldCryptoError } from './field-crypto.errors';
import { Crypto, FieldCryptoService } from './field-crypto.service';
import { getValueKind } from './field-crypto.utils';

class ParticipantCryptoEntity {
  @Encrypted({ type: 'nid', hmacField: 'nid_hmac' })
  nid: string;

  @Encrypted('participant_birth_date')
  participant_birth_date: Date;

  @Encrypted('password')
  password: string;
}

describe('FieldCryptoService', () => {
  const key = Buffer.alloc(32, 7).toString('base64');
  let service: FieldCryptoService;

  beforeEach(() => {
    process.env.FIELD_ENCRYPTION_KEY = key;
    EncryptedFieldRegistry.reset();
    EncryptedFieldRegistry.registerEntity(ParticipantCryptoEntity);
    service = new FieldCryptoService();
  });

  it('round-trips password, nid, and dob with AES-256-GCM', () => {
    const password = service.encrypt('secret-pass', 'password');
    const nid = service.encrypt('1234567890', 'nid');
    const dob = service.encrypt(new Date('1990-05-17T00:00:00.000Z'), 'dob');

    expect(String(password).startsWith('enc:v1:')).toBe(true);
    expect(String(nid).startsWith('enc:v1:')).toBe(true);
    expect(String(dob).startsWith('enc:v1:')).toBe(true);
    expect(password).not.toEqual(service.encrypt('secret-pass', 'password'));

    expect(service.decrypt(password, 'password')).toBe('secret-pass');
    expect(service.decrypt(nid, 'nid')).toBe('1234567890');
    expect(service.decrypt(dob, 'dob')).toEqual(
      new Date('1990-05-17T00:00:00.000Z'),
    );
  });

  it('derives distinct keys per data type and keeps NID HMAC stable', () => {
    const nidCipher = service.encrypt('1234567890', 'nid');
    expect(() => service.decrypt(nidCipher, 'password')).toThrow();

    const first = service.hmacNid('1234567890');
    const second = service.hmacNid('1234567890');
    const other = service.hmacNid('9999999999');
    expect(first).toBe(second);
    expect(first).not.toBe(other);
  });

  it('is idempotent for encrypt and decrypt and restores legacy plaintext', () => {
    const encrypted = service.encrypt('abc', 'nid');
    expect(service.encrypt(encrypted, 'nid')).toBe(encrypted);
    expect(service.decrypt('legacy-nid', 'nid')).toBe('legacy-nid');
    expect(service.decrypt(encrypted, 'nid')).toBe('abc');
  });

  it('encrypts and decrypts decorated record fields and restores DOB dates', () => {
    const record: any = {
      nid: '1234567890',
      participant_birth_date: new Date('1988-01-02T00:00:00.000Z'),
      password: '12345',
    };

    service.encryptRecord(record);
    expect(String(record.nid).startsWith('enc:v1:')).toBe(true);
    expect(record.nid_hmac).toBe(service.hmacNid('1234567890'));
    expect(String(record.participant_birth_date).startsWith('enc:v1:')).toBe(
      true,
    );

    service.decryptRecord(record);
    expect(record.nid).toBe('1234567890');
    expect(record.password).toBe('12345');
    expect(record.participant_birth_date).toEqual(
      new Date('1988-01-02T00:00:00.000Z'),
    );
  });

  it('leaves undecorated password and nid values unchanged', () => {
    EncryptedFieldRegistry.reset();
    const record: any = {
      nid: '1234567890',
      password: '12345',
    };

    service.encryptRecord(record);
    expect(record.nid).toBe('1234567890');
    expect(record.password).toBe('12345');
    expect(record.nid_hmac).toBeUndefined();
  });

  it('decrypts leftover response ciphertext and ignores plaintext', () => {
    const encryptedNid = service.encrypt('1234567890', 'nid');
    const payload = {
      nid: encryptedNid,
      password: 'already-plain',
      dateOfBirth: service.encrypt(new Date('1991-03-04T00:00:00.000Z'), 'dob'),
    };

    const decrypted = service.decryptDeep(payload, [
      'nid',
      'password',
      'dateOfBirth',
    ]);
    expect(decrypted.nid).toBe('1234567890');
    expect(decrypted.password).toBe('already-plain');
    expect(decrypted.dateOfBirth).toEqual(new Date('1991-03-04T00:00:00.000Z'));

    const partial = service.decryptDeep(payload, ['nid']);
    expect(partial.nid).toBe('1234567890');
    expect(String(partial.dateOfBirth).startsWith('enc:v1:')).toBe(true);
  });

  it('preserves UUID-like objects so JSON still serializes them as strings', () => {
    class FakeUuid {
      constructor(private readonly value: string) {}
      toJSON() {
        return this.value;
      }
      toString() {
        return this.value;
      }
    }

    const payload = {
      id: new FakeUuid('f6ad579c-75b0-4991-bd06-8ee71c052251'),
      role_id: new FakeUuid('96cdb2ed-cf30-45f1-9b38-d62957a181cf'),
      nested: [{ zone_id: new FakeUuid('11111111-1111-1111-1111-111111111111') }],
    };

    const decrypted = service.decryptDeep(payload);
    expect(JSON.parse(JSON.stringify(decrypted))).toEqual({
      id: 'f6ad579c-75b0-4991-bd06-8ee71c052251',
      role_id: '96cdb2ed-cf30-45f1-9b38-d62957a181cf',
      nested: [{ zone_id: '11111111-1111-1111-1111-111111111111' }],
    });
  });

  it('encrypts a custom type and keeps HMAC on that type key', () => {
    const cipher = service.encrypt('ACC-100', 'account_no');
    expect(service.decrypt(cipher, 'account_no')).toBe('ACC-100');
    expect(service.hmac('ACC-100', 'account_no')).toBe(
      service.hmac(cipher, 'account_no'),
    );
    expect(service.hmac('ACC-100', 'account_no')).not.toBe(
      service.hmacNid('ACC-100'),
    );
  });

  it('rejects a type that does not match the column name', () => {
    expect(() => service.encrypt('secret-pass', 'yyy', 'password')).toThrow(
      'Encryption type "yyy" must match the column name "password".',
    );
    expect(() => service.decrypt('enc:v1:abc', 'yyy', 'password')).toThrow(
      FieldCryptoError,
    );
  });

  it('returns the failed ciphertext and table name when decrypt fails', () => {
    const cipher = String(service.encrypt('secret-pass', 'password'));
    const tampered = `${cipher.slice(0, -2)}aa`;

    expect(() =>
      service.decrypt(tampered, 'password', 'password', 'users'),
    ).toThrow(
      `Cannot decrypt "password". The ciphertext was changed or cannot be opened with this key. Ciphertext: ${tampered}. Table: users.`,
    );

    expect(() =>
      service.decryptRecord(
        { id: 'user-1', password: 'enc:v1:abc' },
        [{ property: 'password', type: 'password' }],
        'users',
      ),
    ).toThrow(
      'Cannot decrypt "password". The stored value is not valid enc:v1 ciphertext. Ciphertext: enc:v1:abc. Table: users.',
    );
  });

  it('encrypts and decrypts a single DTO string with the master key', () => {
    const cipher = service.encryptValue('dto-secret');

    expect(String(cipher).startsWith('enc:v1:')).toBe(true);
    expect(cipher).not.toEqual(service.encryptValue('dto-secret'));
    expect(service.decryptValue(cipher)).toBe('dto-secret');
    expect(service.encryptValue(cipher)).toBe(cipher);
    expect(service.decryptValue('plain-dto')).toBe('plain-dto');
  });

  it('keeps DTO master-key ciphertext separate from column keys', () => {
    const dtoCipher = service.encryptValue('secret-pass');
    const columnCipher = service.encrypt('secret-pass', 'password');

    expect(() => service.decrypt(dtoCipher, 'password')).toThrow(FieldCryptoError);
    expect(() => service.decryptValue(columnCipher)).toThrow(FieldCryptoError);
  });

  it('encrypts and decrypts a DTO value with an optional type key', () => {
    const passwordCipher = service.encryptValue('secret-pass', 'password');
    const nidCipher = service.encryptValue('1234567890', 'nid');

    expect(service.decryptValue(passwordCipher, 'password')).toBe('secret-pass');
    expect(service.decryptValue(nidCipher, 'nid')).toBe('1234567890');
    expect(service.decrypt(passwordCipher, 'password')).toBe('secret-pass');
    expect(service.decryptValue(service.encrypt('secret-pass', 'password'), 'password')).toBe(
      'secret-pass',
    );
  });

  it('returns the failed ciphertext when DTO decrypt fails', () => {
    const cipher = String(service.encryptValue('dto-secret'));
    const tampered = `${cipher.slice(0, -2)}aa`;

    expect(() => service.decryptValue(tampered)).toThrow(
      `Cannot decrypt the encrypted value. The ciphertext was changed or cannot be opened with this key. Ciphertext: ${tampered}.`,
    );
  });

  it('restores the original string, number, or boolean type after decryptValue', () => {
    const textCipher = service.encryptValue('12345');
    const numberCipher = service.encryptValue(12345);
    const flagCipher = service.encryptValue(true);

    expect(service.decryptValue(textCipher)).toBe('12345');
    expect(service.decryptValue(numberCipher)).toBe(12345);
    expect(service.decryptValue(flagCipher)).toBe(true);
    expect(service.decryptValue(12345)).toBe(12345);
  });

  it('reports whether a value is encrypted, a string, or a number', () => {
    const cipher = service.encryptValue('dto-secret');

    expect(getValueKind(cipher)).toBe('encrypted');
    expect(getValueKind('dto-secret')).toBe('string');
    expect(getValueKind(12345)).toBe('number');
    expect(service.getValueKind(cipher)).toBe('encrypted');
    expect(Crypto.getValueKind('dto-secret')).toBe('string');
    expect(FieldCryptoService.getValueKind(12345)).toBe('number');
    expect(Crypto.isEncryptedValue(cipher)).toBe(true);
    expect(Crypto.isEncryptedValue('dto-secret')).toBe(false);
    expect(FieldCryptoService.isEncryptedValue(cipher)).toBe(true);
  });

  it('encrypts and decrypts a DTO value without constructor injection', () => {
    const cipher = Crypto.encryptValue('dto-secret');
    const typedCipher = FieldCryptoService.encryptValue('secret-pass', 'password');

    expect(String(cipher).startsWith('enc:v1:')).toBe(true);
    expect(Crypto.decryptValue(cipher)).toBe('dto-secret');
    expect(FieldCryptoService.decryptValue(cipher)).toBe('dto-secret');
    expect(service.decryptValue(cipher)).toBe('dto-secret');
    expect(Crypto.decryptValue(typedCipher, 'password')).toBe('secret-pass');
    expect(service.decryptValue(typedCipher, 'password')).toBe('secret-pass');
  });

  it('returns the failed ciphertext when a typed DTO value is opened with the wrong key', () => {
    const masterCipher = String(service.encryptValue('secret-pass'));
    const passwordCipher = String(service.encryptValue('secret-pass', 'password'));
    const nidCipher = String(service.encryptValue('1234567890', 'nid'));

    expect(() => service.decryptValue(masterCipher, 'password')).toThrow(
      `Cannot decrypt "password". The ciphertext was changed or cannot be opened with this key. Ciphertext: ${masterCipher}.`,
    );
    expect(() => service.decryptValue(passwordCipher)).toThrow(
      `Cannot decrypt the encrypted value. The ciphertext was changed or cannot be opened with this key. Ciphertext: ${passwordCipher}.`,
    );
    expect(() => service.decryptValue(nidCipher, 'password')).toThrow(
      `Cannot decrypt "password". The ciphertext was changed or cannot be opened with this key. Ciphertext: ${nidCipher}.`,
    );
  });

  it('recomputes password HMAC after the value is already encrypted', () => {
    const record: any = { password: '12345' };
    const fields = [
      { property: 'password', type: 'password', hmacField: 'hmac_password' },
    ];

    service.encryptRecord(record, fields);
    const firstHmac = record.hmac_password;
    expect(String(record.password).startsWith('enc:v1:')).toBe(true);
    expect(firstHmac).toBe(service.hmac('12345', 'password'));

    service.encryptRecord(record, fields);
    expect(record.hmac_password).toBe(firstHmac);
    expect(service.decrypt(record.password, 'password')).toBe('12345');
  });
});
