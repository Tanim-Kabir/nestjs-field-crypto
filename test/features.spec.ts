import { of } from 'rxjs';
import { CassandraCryptoWrap } from '../src/cassandra-crypto.wrap';
import { CryptoModule } from '../src/crypto.module';
import { Encrypted } from '../src/encrypted.decorator';
import { EncryptedFieldRegistry } from '../src/encrypted-field.registry';
import { Decrypt } from '../src/decrypt.decorator';
import { FieldCryptoInterceptor } from '../src/field-crypto.interceptor';
import { FieldCryptoService } from '../src/field-crypto.service';
import { deriveKey } from '../src/field-crypto.utils';
import { FIELD_CRYPTO_SALT } from '../src/field-crypto.constants';
import * as crypto from 'crypto';

class UserTableEntity {
  @Encrypted('password')
  password: string;
}

describe('remaining nestjs-field-crypto features', () => {
  const key = Buffer.alloc(32, 11).toString('base64');
  let service: FieldCryptoService;

  beforeEach(() => {
    process.env.FIELD_ENCRYPTION_KEY = key;
    EncryptedFieldRegistry.reset();
    EncryptedFieldRegistry.registerEntity(UserTableEntity);
    service = new FieldCryptoService();
  });

  it('exports CryptoModule', () => {
    expect(CryptoModule).toBeDefined();
  });

  it('disables encryption when FIELD_ENCRYPTION_KEY is missing', () => {
    delete process.env.FIELD_ENCRYPTION_KEY;
    const disabled = new FieldCryptoService();
    expect(disabled.isEnabled()).toBe(false);
    expect(disabled.encrypt('12345', 'password')).toBe('12345');
    expect(disabled.decrypt('12345', 'password')).toBe('12345');
    expect(disabled.encryptValue('12345')).toBe('12345');
    expect(disabled.decryptValue('12345')).toBe('12345');
  });

  it('accepts a 32-byte utf8 master key and a hashed fallback key', () => {
    process.env.FIELD_ENCRYPTION_KEY = '12345678901234567890123456789012';
    const utf8Service = new FieldCryptoService();
    const utf8Cipher = utf8Service.encrypt('12345', 'password');
    expect(utf8Service.decrypt(utf8Cipher, 'password')).toBe('12345');

    process.env.FIELD_ENCRYPTION_KEY = 'short-key';
    const hashedService = new FieldCryptoService();
    const hashedCipher = hashedService.encrypt('12345', 'password');
    expect(hashedService.decrypt(hashedCipher, 'password')).toBe('12345');
  });

  it('keeps HKDF output stable for Node 14 fallback and native hkdfSync', () => {
    const masterKey = Buffer.alloc(32, 11);
    const derived = deriveKey(masterKey, 'aes:password');
    expect(derived).toHaveLength(32);

    const hkdfSync = (crypto as any).hkdfSync;
    if (typeof hkdfSync === 'function') {
      const native = Buffer.from(
        hkdfSync('sha256', masterKey, FIELD_CRYPTO_SALT, 'aes:password', 32),
      );
      expect(derived.equals(native)).toBe(true);
    }
  });

  it('encrypts password on updateAsync and leaves the query usable', async () => {
    const store: any[] = [{ id: 'user-1', password: 'old' }];
    const Model: any = function (this: any, value: any) {
      Object.assign(this, value);
    };
    Model.updateAsync = async (_query: any, updateValue: any) => {
      Object.assign(store[0], updateValue);
      return true;
    };
    Model.get_table_name = () => 'users';

    const wrap = new CassandraCryptoWrap(service);
    wrap.wrapModel(Model, undefined, UserTableEntity);
    await Model.updateAsync({ id: 'user-1' }, { password: '12345' });

    expect(String(store[0].password).startsWith('enc:v1:')).toBe(true);
    expect(service.decrypt(store[0].password, 'password')).toBe('12345');
  });

  it('skips response decryption on health and docs URLs', (done) => {
    class HealthController {
      @Decrypt(['password'])
      ready() {
        return null;
      }
    }

    const interceptor = new FieldCryptoInterceptor(service);
    const encryptedPassword = service.encrypt('12345', 'password');
    const urls = ['/health', '/docs'];
    let remaining = urls.length;

    urls.forEach((url) => {
      const context: any = {
        getType: () => 'http',
        getHandler: () => HealthController.prototype.ready,
        getClass: () => HealthController,
        switchToHttp: () => ({
          getRequest: () => ({ originalUrl: url }),
        }),
      };

      interceptor
        .intercept(context, {
          handle: () => of({ password: encryptedPassword }),
        } as any)
        .subscribe((data) => {
          expect(data.password).toBe(encryptedPassword);
          remaining -= 1;
          if (remaining === 0) {
            done();
          }
        });
    });
  });
});
