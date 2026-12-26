const { auth, Client } = require('cassandra-driver');
const {
  CassandraCryptoWrap,
  EncryptedFieldRegistry,
  FieldCryptoService,
  Encrypted,
} = require('../dist');

class UserTableEntity {}
Encrypted('password')(UserTableEntity.prototype, 'password');

const TABLE = 'nestjs_field_crypto_query_option_test';

async function main() {
  const client = new Client({
    contactPoints: ['192.168.8.201'],
    keyspace: 'upg',
    authProvider: new auth.PlainTextAuthProvider('cassandra', 'cassandra'),
    socketOptions: { connectTimeout: 10000, readTimeout: 20000 },
  });

  await client.connect();
  const users = await client.execute('SELECT id, password FROM users LIMIT 1');
  if (!users.rowLength) {
    throw new Error('users table returned no rows');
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

  const Model = function (value) {
    Object.assign(this, value);
  };
  Model.findOneAsync = async (query) => {
    const result = await client.execute(
      `SELECT id, email, password FROM ${TABLE} WHERE id = ?`,
      [query.id],
      { prepare: true },
    );
    return result.first();
  };
  Model.findAsync = async (query) => {
    const row = await Model.findOneAsync(query);
    return row ? [row] : [];
  };
  Model.get_table_name = () => TABLE;
  wrap.wrapModel(Model, undefined, UserTableEntity);

  const encrypted = await Model.findOneAsync({ id: 'user-1' }, { decrypt: false });
  const decrypted = await Model.findOneAsync(
    { id: 'user-1' },
    { decrypt: ['password'] },
  );

  await client.execute(`DROP TABLE IF EXISTS ${TABLE}`);
  client.shutdown();

  const result = {
    usersReadable: true,
    storedLooksEncrypted: String(encrypted.password).startsWith('enc:v1:'),
    decryptFalseKeepsCiphertext: String(encrypted.password).startsWith('enc:v1:'),
    decryptPasswordOption: decrypted.password === '12345',
  };

  if (
    !result.decryptFalseKeepsCiphertext ||
    !result.decryptPasswordOption
  ) {
    console.log(JSON.stringify({ ...result, encrypted, decrypted }, null, 2));
    process.exit(1);
  }

  console.log(JSON.stringify(result));
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
