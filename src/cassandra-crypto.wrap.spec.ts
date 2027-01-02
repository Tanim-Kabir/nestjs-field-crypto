import { CassandraCryptoWrap } from './cassandra-crypto.wrap';
import { Encrypted } from './encrypted.decorator';
import { EncryptedFieldRegistry } from './encrypted-field.registry';
import { FieldCryptoService } from './field-crypto.service';

class ParticipantCryptoEntity {
  @Encrypted({ type: 'nid', hmacField: 'nid_hmac' })
  nid: string;

  @Encrypted('participant_birth_date')
  participant_birth_date: Date;
}

describe('CassandraCryptoWrap', () => {
  const key = Buffer.alloc(32, 9).toString('base64');
  let crypto: FieldCryptoService;
  let wrap: CassandraCryptoWrap;

  beforeEach(() => {
    process.env.FIELD_ENCRYPTION_KEY = key;
    EncryptedFieldRegistry.reset();
    EncryptedFieldRegistry.registerEntity(ParticipantCryptoEntity);
    crypto = new FieldCryptoService();
    wrap = new CassandraCryptoWrap(crypto);
  });

  function createModel() {
    const store: any[] = [];
    const Model: any = function (this: any, value: any) {
      Object.assign(this, value);
    };
    Model.prototype.saveAsync = async function () {
      store.push({ ...this });
      return this;
    };
    const rawFind = async (query: any, options: any = {}) => {
      Model.lastFindOptions = options;
      return store
        .filter((row) =>
          Object.keys(query).every((keyName) => row[keyName] === query[keyName]),
        )
        .map((row) => ({ ...row }));
    };
    Model.findAsync = rawFind;
    Model.findOneAsync = async (query: any, options: any = {}) => {
      const rows = await rawFind(query, options);
      return rows[0] || null;
    };
    Model.updateAsync = async () => true;
    Model.get_table_name = () => 'participants';
    return { Model, store };
  }

  it('encrypts on save, decrypts on read, and restores plaintext on the instance', async () => {
    const { Model, store } = createModel();
    wrap.wrapModel(Model, undefined, ParticipantCryptoEntity);

    const instance = new Model({
      id: '1',
      nid: '1234567890',
      participant_birth_date: new Date('1991-03-04T00:00:00.000Z'),
    });
    await instance.saveAsync();

    expect(instance.nid).toBe('1234567890');
    expect(store[0].nid.startsWith('enc:v1:')).toBe(true);
    expect(store[0].nid_hmac).toBe(crypto.hmacNid('1234567890'));
    expect(String(store[0].participant_birth_date).startsWith('enc:v1:')).toBe(
      true,
    );

    const rows = await Model.findAsync({ nid: '1234567890' });
    expect(rows).toHaveLength(1);
    expect(String(rows[0].nid).startsWith('enc:v1:')).toBe(true);
    expect(String(rows[0].participant_birth_date).startsWith('enc:v1:')).toBe(
      true,
    );

    const decrypted = await Model.findAsync(
      { nid: '1234567890' },
      { decrypt: true },
    );
    expect(decrypted[0].nid).toBe('1234567890');
    expect(decrypted[0].participant_birth_date).toEqual(
      new Date('1991-03-04T00:00:00.000Z'),
    );
  });

  it('leaves undecorated password values unchanged on save and read', async () => {
    EncryptedFieldRegistry.reset();
    const { Model, store } = createModel();
    wrap.wrapModel(Model);

    const instance = new Model({
      id: '1',
      password: '12345',
      nid: '1234567890',
    });
    await instance.saveAsync();

    expect(instance.password).toBe('12345');
    expect(store[0].password).toBe('12345');
    expect(store[0].nid).toBe('1234567890');

    const rows = await Model.findAsync({ id: '1' });
    expect(rows[0].password).toBe('12345');
    expect(rows[0].nid).toBe('1234567890');
  });

  it('honors query decrypt options and strips decrypt before Cassandra', async () => {
    const { Model, store } = createModel();
    wrap.wrapModel(Model, undefined, ParticipantCryptoEntity);

    const instance = new Model({
      id: '1',
      nid: '1234567890',
      participant_birth_date: new Date('1991-03-04T00:00:00.000Z'),
    });
    await instance.saveAsync();

    const encrypted = await Model.findOneAsync(
      { nid: '1234567890' },
      { decrypt: false, raw: true },
    );
    expect(String(encrypted.nid).startsWith('enc:v1:')).toBe(true);
    expect(String(encrypted.participant_birth_date).startsWith('enc:v1:')).toBe(
      true,
    );
    expect(Model.lastFindOptions.decrypt).toBeUndefined();
    expect(Model.lastFindOptions.raw).toBe(true);

    const partial = await Model.findOneAsync(
      { nid: '1234567890' },
      { decrypt: ['nid'] },
    );
    expect(partial.nid).toBe('1234567890');
    expect(String(partial.participant_birth_date).startsWith('enc:v1:')).toBe(
      true,
    );

    const full = await Model.findOneAsync(
      { nid: '1234567890' },
      { decrypt: ['nid', 'participant_birth_date'] },
    );
    expect(full.nid).toBe('1234567890');
    expect(full.participant_birth_date).toEqual(
      new Date('1991-03-04T00:00:00.000Z'),
    );
    expect(store[0].nid.startsWith('enc:v1:')).toBe(true);
  });

  it('encrypts a password HMAC field when saveAsync calls save', async () => {
    class UserHmacEntity {
      @Encrypted({ type: 'password', hmacField: 'hmac_password' })
      password: string;
    }

    EncryptedFieldRegistry.reset();
    EncryptedFieldRegistry.registerEntity(UserHmacEntity);

    const store: any[] = [];
    const Model: any = function (this: any, value: any) {
      Object.assign(this, value);
    };
    Model.prototype.save = function (callback: any) {
      store.push({ ...this });
      if (typeof callback === 'function') {
        callback(null, this);
      }
      return this;
    };
    Model.prototype.saveAsync = function () {
      return new Promise((resolve, reject) => {
        this.save((error: any, value: any) => {
          if (error) {
            reject(error);
            return;
          }
          resolve(value);
        });
      });
    };
    Model.get_table_name = () => 'users';

    wrap.wrapModel(Model, undefined, UserHmacEntity);
    const instance = new Model({
      id: 'user-1',
      password: '12345',
    });

    await instance.saveAsync();

    expect(instance.password).toBe('12345');
    expect(store[0].password.startsWith('enc:v1:')).toBe(true);
    expect(store[0].hmac_password).toBe(crypto.hmac('12345', 'password'));
  });

  it('rewrites an HMAC lookup without changing the caller materialized view', async () => {
    const { Model, store } = createModel();
    wrap.wrapModel(Model, undefined, ParticipantCryptoEntity);

    const instance = new Model({
      id: '1',
      nid: '1234567890',
    });
    await instance.saveAsync();

    const rows = await Model.findAsync(
      { nid: '1234567890' },
      { materialized_view: 'accounts_by_nid_hmac' },
    );

    expect(rows).toHaveLength(1);
    expect(Model.lastFindOptions.materialized_view).toBe('accounts_by_nid_hmac');
    expect(store[0].nid_hmac).toBe(crypto.hmacNid('1234567890'));
  });

  it('falls back from an HMAC view to a plaintext view when the HMAC lookup is empty', async () => {
    const { Model } = createModel();
    Model._properties = {
      schema: {
        materialized_views: {
          accounts_by_nid_hmac: { key: [['nid_hmac']] },
          accounts_by_nid: { key: [['nid']] },
        },
      },
    };
    wrap.wrapModel(Model, undefined, ParticipantCryptoEntity);

    const rows = await Model.findAsync(
      { nid: 'missing' },
      { materialized_view: 'accounts_by_nid_hmac' },
    );

    expect(rows).toHaveLength(0);
    expect(Model.lastFindOptions.materialized_view).toBe('accounts_by_nid');
    expect(Model.lastFindOptions.decrypt).toBeUndefined();
  });
});
