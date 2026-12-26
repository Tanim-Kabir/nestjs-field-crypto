import { auth, Client } from 'cassandra-driver';
import { Encrypted } from '../src/encrypted.decorator';
import { EncryptedFieldRegistry } from '../src/encrypted-field.registry';
import { FieldCryptoService } from '../src/field-crypto.service';
import { CassandraCryptoWrap } from '../src/cassandra-crypto.wrap';

class UserTableEntity {
  @Encrypted('password')
  password: string;
}

class HmacTestEntity {
  @Encrypted({ type: 'test_nid', hmacField: 'test_hmac' })
  test_nid: string;
}

const HOSTS = ['192.168.8.201', '127.0.0.1'];

async function connect(): Promise<Client | null> {
  for (const host of HOSTS) {
    const client = new Client({
      contactPoints: [host],
      authProvider: new auth.PlainTextAuthProvider('cassandra', 'cassandra'),
      keyspace: 'upg',
      socketOptions: { connectTimeout: 10000, readTimeout: 20000 },
    });
    try {
      await client.connect();
      return client;
    } catch (error) {
      client.shutdown();
    }
  }
  return null;
}

describe('live Cassandra users table and HMAC test table', () => {
  let client: Client | null = null;

  beforeAll(async () => {
    client = await connect();
  }, 20000);

  afterAll(async () => {
    if (!client) {
      return;
    }
    await client.execute(
      'DROP TABLE IF EXISTS nestjs_field_crypto_users_test',
    );
    await client.execute('DROP TABLE IF EXISTS nestjs_field_crypto_hmac_test');
    client.shutdown();
  });

  it('reads the users table and round-trips password plus test_hmac on live tables', async () => {
    if (!client) {
      console.warn(
        'Skipping live Cassandra test: 192.168.8.201 and 127.0.0.1:9042 are unreachable.',
      );
      return;
    }

    const usersColumns = await client.execute(
      "SELECT column_name FROM system_schema.columns WHERE keyspace_name = 'upg' AND table_name = 'users'",
    );
    const columnNames = usersColumns.rows.map((row) => row.column_name);
    expect(columnNames).toEqual(expect.arrayContaining(['id', 'email', 'password']));

    const sample = await client.execute(
      'SELECT id, email, password FROM users LIMIT 1',
    );
    expect(sample.rowLength).toBeGreaterThanOrEqual(0);

    process.env.FIELD_ENCRYPTION_KEY = Buffer.alloc(32, 13).toString('base64');
    EncryptedFieldRegistry.reset();
    EncryptedFieldRegistry.registerEntity(UserTableEntity);
    EncryptedFieldRegistry.registerEntity(HmacTestEntity);
    const cryptoService = new FieldCryptoService();
    const wrap = new CassandraCryptoWrap(cryptoService);

    await client.execute(
      'CREATE TABLE IF NOT EXISTS nestjs_field_crypto_users_test (id text PRIMARY KEY, email text, password text)',
    );
    await client.execute(
      'CREATE TABLE IF NOT EXISTS nestjs_field_crypto_hmac_test (id text PRIMARY KEY, test_nid text, test_hmac text)',
    );

    const encryptedPassword = String(
      cryptoService.encrypt('12345', 'password'),
    );
    await client.execute(
      'INSERT INTO nestjs_field_crypto_users_test (id, email, password) VALUES (?, ?, ?)',
      ['user-1', 'user@example.com', encryptedPassword],
      { prepare: true },
    );
    const storedUser = await client.execute(
      'SELECT password FROM nestjs_field_crypto_users_test WHERE id = ?',
      ['user-1'],
      { prepare: true },
    );
    expect(String(storedUser.first().password).startsWith('enc:v1:')).toBe(true);
    expect(cryptoService.decrypt(storedUser.first().password, 'password')).toBe(
      '12345',
    );

    const hmac = cryptoService.hmac('1234567890', 'test_nid');
    const encryptedNid = String(cryptoService.encrypt('1234567890', 'test_nid'));
    await client.execute(
      'INSERT INTO nestjs_field_crypto_hmac_test (id, test_nid, test_hmac) VALUES (?, ?, ?)',
      ['1', encryptedNid, hmac],
      { prepare: true },
    );
    const storedHmac = await client.execute(
      'SELECT test_nid, test_hmac FROM nestjs_field_crypto_hmac_test WHERE test_hmac = ? ALLOW FILTERING',
      [hmac],
      { prepare: true },
    );
    expect(storedHmac.first().test_hmac).toBe(hmac);
    expect(cryptoService.decrypt(storedHmac.first().test_nid, 'test_nid')).toBe(
      '1234567890',
    );

    expect(wrap).toBeDefined();
  }, 30000);
});
