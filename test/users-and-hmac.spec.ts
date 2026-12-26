import { CassandraCryptoWrap } from '../src/cassandra-crypto.wrap';
import { Decrypt } from '../src/decrypt.decorator';
import { Encrypted } from '../src/encrypted.decorator';
import { EncryptedFieldRegistry } from '../src/encrypted-field.registry';
import { FieldCryptoInterceptor } from '../src/field-crypto.interceptor';
import { FieldCryptoService } from '../src/field-crypto.service';
import { of } from 'rxjs';

class UserTableEntity {
  @Encrypted({ type: 'password', hmacField: 'hmac_password' })
  password: string;
}

class HmacTestEntity {
  @Encrypted({ type: 'test_nid', hmacField: 'test_hmac' })
  test_nid: string;
}

describe('users table password and test HMAC column', () => {
  const key = Buffer.alloc(32, 3).toString('base64');
  let crypto: FieldCryptoService;
  let wrap: CassandraCryptoWrap;

  beforeEach(() => {
    process.env.FIELD_ENCRYPTION_KEY = key;
    EncryptedFieldRegistry.reset();
    EncryptedFieldRegistry.registerEntity(UserTableEntity);
    EncryptedFieldRegistry.registerEntity(HmacTestEntity);
    crypto = new FieldCryptoService();
    wrap = new CassandraCryptoWrap(crypto);
  });

  function createModel(tableName: string) {
    const store: any[] = [];
    const Model: any = function (this: any, value: any) {
      Object.assign(this, value);
    };
    Model.prototype.saveAsync = async function () {
      store.push({ ...this });
      return this;
    };
    const rawFind = async (query: any) => {
      return store
        .filter((row) =>
          Object.keys(query).every((keyName) => row[keyName] === query[keyName]),
        )
        .map((row) => ({ ...row }));
    };
    Model.findAsync = rawFind;
    Model.findOneAsync = async (query: any) => {
      const rows = await rawFind(query);
      return rows[0] || null;
    };
    Model.updateAsync = async (_query: any, updateValue: any) => {
      Object.assign(store[0], updateValue);
      return true;
    };
    Model.get_table_name = () => tableName;
    return { Model, store };
  }

  it('encrypts users.password on save, decrypts on read, and restores plaintext', async () => {
    const { Model, store } = createModel('users');
    wrap.wrapModel(Model, undefined, UserTableEntity);

    const instance = new Model({
      id: 'user-1',
      email: 'user@example.com',
      password: '12345',
    });
    await instance.saveAsync();

    expect(instance.password).toBe('12345');
    expect(store[0].password.startsWith('enc:v1:')).toBe(true);
    expect(store[0].hmac_password).toBe(crypto.hmac('12345', 'password'));
    expect(store[0].email).toBe('user@example.com');

    const row = await Model.findOneAsync({ email: 'user@example.com' });
    expect(String(row.password).startsWith('enc:v1:')).toBe(true);

    const encrypted = await Model.findOneAsync(
      { email: 'user@example.com' },
      { decrypt: false },
    );
    expect(String(encrypted.password).startsWith('enc:v1:')).toBe(true);

    const selected = await Model.findOneAsync(
      { email: 'user@example.com' },
      { decrypt: ['password'] },
    );
    expect(selected.password).toBe('12345');
  });

  it('writes test_hmac, rewrites lookup to the HMAC column, and decrypts test_nid', async () => {
    const { Model, store } = createModel('hmac_test');
    wrap.wrapModel(Model, undefined, HmacTestEntity);

    const instance = new Model({
      id: '1',
      test_nid: '1234567890',
    });
    await instance.saveAsync();

    expect(instance.test_nid).toBe('1234567890');
    expect(store[0].test_nid.startsWith('enc:v1:')).toBe(true);
    expect(store[0].test_hmac).toBe(crypto.hmac('1234567890', 'test_nid'));

    const rows = await Model.findAsync({ test_nid: '1234567890' });
    expect(rows).toHaveLength(1);
    expect(String(rows[0].test_nid).startsWith('enc:v1:')).toBe(true);

    const decrypted = await Model.findAsync(
      { test_nid: '1234567890' },
      { decrypt: ['test_nid'] },
    );
    expect(decrypted[0].test_nid).toBe('1234567890');
  });

  it('rewrites a password lookup to hmac_password', async () => {
    const { Model, store } = createModel('users');
    wrap.wrapModel(Model, undefined, UserTableEntity);

    const instance = new Model({
      id: 'user-1',
      email: 'user@example.com',
      password: '12345',
    });
    await instance.saveAsync();

    const row = await Model.findOneAsync({ password: '12345' });
    expect(row).toBeTruthy();
    expect(String(row.password).startsWith('enc:v1:')).toBe(true);
    expect(store[0].hmac_password).toBe(crypto.hmac('12345', 'password'));
  });

  it('decrypts only the fields named by @Decrypt on the endpoint', (done) => {
    class UsersController {
      @Decrypt(['password'])
      list() {
        return null;
      }

      listEncrypted() {
        return null;
      }
    }

    const interceptor = new FieldCryptoInterceptor(crypto);
    const encryptedPassword = crypto.encrypt('12345', 'password');
    const encryptedNid = crypto.encrypt('1234567890', 'nid');
    const payload = {
      password: encryptedPassword,
      email: 'user@example.com',
      nested: { test_nid: encryptedNid },
    };

    const decryptContext: any = {
      getType: () => 'http',
      getHandler: () => UsersController.prototype.list,
      getClass: () => UsersController,
      switchToHttp: () => ({
        getRequest: () => ({ originalUrl: '/api/v1/users' }),
      }),
    };

    interceptor
      .intercept(decryptContext, {
        handle: () => of({ ...payload, nested: { ...payload.nested } }),
      } as any)
      .subscribe((data) => {
        expect(data.password).toBe('12345');
        expect(data.email).toBe('user@example.com');
        expect(data.nested.test_nid).toBe(encryptedNid);

        const closedContext: any = {
          getType: () => 'http',
          getHandler: () => UsersController.prototype.listEncrypted,
          getClass: () => UsersController,
          switchToHttp: () => ({
            getRequest: () => ({ originalUrl: '/api/v1/users' }),
          }),
        };

        interceptor
          .intercept(closedContext, {
            handle: () => of({ ...payload, nested: { ...payload.nested } }),
          } as any)
          .subscribe((closed) => {
            expect(closed.password).toBe(encryptedPassword);
            expect(closed.nested.test_nid).toBe(encryptedNid);
            done();
          });
      });
  });
});
