const { auth, Client } = require('cassandra-driver');

async function main() {
  const client = new Client({
    contactPoints: ['192.168.8.201'],
    keyspace: 'upg',
    authProvider: new auth.PlainTextAuthProvider('cassandra', 'cassandra'),
    socketOptions: { connectTimeout: 10000, readTimeout: 20000 },
  });
  await client.connect();

  const emails = await client.execute('SELECT id, email FROM users');
  const leftovers = emails.rows.filter((row) =>
    String(row.email || '').startsWith('crypto.query.'),
  );
  const tables = await client.execute(
    "SELECT table_name FROM system_schema.tables WHERE keyspace_name = 'upg'",
  );
  const cryptoTables = tables.rows
    .map((row) => row.table_name)
    .filter((name) => String(name).startsWith('nestjs_field_crypto_'));

  for (const table of cryptoTables) {
    await client.execute(`DROP TABLE IF EXISTS ${table}`);
  }

  const users = await client.execute('SELECT password FROM users');
  let encrypted = 0;
  for (const row of users.rows) {
    if (String(row.password || '').startsWith('enc:v1:')) {
      encrypted += 1;
    }
  }

  console.log(
    JSON.stringify({
      leftoverTestUsers: leftovers.length,
      droppedTempTables: cryptoTables,
      users: users.rowLength,
      encryptedPasswords: encrypted,
    }),
  );
  client.shutdown();
}

main().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
