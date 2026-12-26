import { auth, Client } from 'cassandra-driver';
import { CassandraCryptoWrap } from '../src/cassandra-crypto.wrap';
import { Encrypted } from '../src/encrypted.decorator';
import { EncryptedFieldRegistry } from '../src/encrypted-field.registry';
import { FieldCryptoService } from '../src/field-crypto.service';

class UserTableEntity {
  @Encrypted('password')
  password: string;
}

const TABLE = 'nestjs_field_crypto_query_option_test';

async function connect(): Promise<Client | null> {
  const keyspace = process.env.CASSANDRA_KEYSPACE;
  if (!keyspace) {
    return null;
  }

  const client = new Client({
    contactPoints: (process.env.CASSANDRA_HOST || '127.0.0.1')
      .split(',')
      .map((host) => host.trim())
      .filter(Boolean),
    keyspace,
    authProvider: new auth.PlainTextAuthProvider(
      process.env.CASSANDRA_USER || 'cassandra',
      process.env.CASSANDRA_PASSWORD || 'cassandra',
    ),
    socketOptions: { connectTimeout: 10000, readTimeout: 20000 },
  });
  try {
    await client.connect();
    return client;
  } catch (error) {
    client.shutdown();
    return null;
  }
}

describe('live Cassandra query-option decrypt', () => {
  let client: Client | null = null;

  beforeAll(async () => {
    client = await connect();
  }, 20000);

  afterAll(async () => {
    if (!client) {
      return;
    }
    await client.execute(`DROP TABLE IF EXISTS ${TABLE}`);
    client.shutdown();
  });

  it('decrypts a live temp-table password only when asked', async () => {
    if (!client) {
      console.warn(
        'Skipping live query-option test: set CASSANDRA_KEYSPACE and make CASSANDRA_HOST reachable.',
      );
      return;
    }

    process.env.FIELD_ENCRYPTION_KEY = Buffer.alloc(32, 13).toString('base64');
    EncryptedFieldRegistry.reset();
    EncryptedFieldRegistry.registerEntity(UserTableEntity);
    const crypto = new FieldCryptoService();
    const wrap = new CassandraCryptoWrap(crypto);

    await client.execute(
      `CREATE TABLE IF NOT EXISTS ${TABLE} (id text PRIMARY KEY, email text, password text)`,
    );

    const encryptedPassword = String(crypto.encrypt('12345', 'password'));
    await client.execute(
      `INSERT INTO ${TABLE} (id, email, password) VALUES (?, ?, ?)`,
      ['user-1', 'crypto-query@example.com', encryptedPassword],
      { prepare: true },
    );

    const Model: any = function (this: any, value: any) {
      Object.assign(this, value);
    };
    Model.findOneAsync = async (query: any) => {
      const result = await client.execute(
        `SELECT id, email, password FROM ${TABLE} WHERE id = ?`,
        [query.id],
        { prepare: true },
      );
      return result.first();
    };
    Model.findAsync = async (query: any) => {
      const row = await Model.findOneAsync(query);
      return row ? [row] : [];
    };
    Model.get_table_name = () => TABLE;
    wrap.wrapModel(Model, undefined, UserTableEntity);

    const encrypted = await Model.findOneAsync(
      { id: 'user-1' },
      { decrypt: false },
    );
    expect(String(encrypted.password).startsWith('enc:v1:')).toBe(true);

    const decrypted = await Model.findOneAsync(
      { id: 'user-1' },
      { decrypt: ['password'] },
    );
    expect(decrypted.password).toBe('12345');
  }, 30000);
});
