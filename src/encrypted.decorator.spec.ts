import { Encrypted } from './encrypted.decorator';
import { EncryptedFieldRegistry } from './encrypted-field.registry';
import { FieldCryptoError } from './field-crypto.errors';

class UserCryptoEntity {
  @Encrypted('password')
  password: string;
}

class AccountCryptoEntity {
  @Encrypted({ type: 'account_no', hmacField: 'account_no_hmac' })
  account_no: string;
}

describe('Encrypted decorator', () => {
  beforeEach(() => {
    EncryptedFieldRegistry.reset();
    EncryptedFieldRegistry.registerEntity(UserCryptoEntity);
    EncryptedFieldRegistry.registerEntity(AccountCryptoEntity);
  });

  it('registers decorated fields on the entity class', () => {
    expect(EncryptedFieldRegistry.getFieldsForEntity(UserCryptoEntity)).toEqual([
      { property: 'password', type: 'password', hmacField: undefined },
    ]);
  });

  it('accepts any type string and an optional HMAC column', () => {
    expect(
      EncryptedFieldRegistry.getFieldsForEntity(AccountCryptoEntity),
    ).toEqual([
      {
        property: 'account_no',
        type: 'account_no',
        hmacField: 'account_no_hmac',
      },
    ]);
  });

  it('rejects an empty encryption type', () => {
    expect(() => Encrypted('')).toThrow(FieldCryptoError);
    expect(() => Encrypted('')).toThrow(
      'Encryption type is required. Example: @Encrypted("password").',
    );
  });

  it('rejects a type that does not match the column name', () => {
    expect(() => Encrypted('nid')({}, 'participant_nid')).toThrow(
      'Encryption type "nid" must match the column name "participant_nid".',
    );
  });
});
