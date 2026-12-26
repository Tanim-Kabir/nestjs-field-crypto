const { Client, auth } = require('cassandra-driver');

async function main() {
  const client = new Client({
    contactPoints: ['192.168.8.201'],
    keyspace: 'upg',
    authProvider: new auth.PlainTextAuthProvider('cassandra', 'cassandra'),
    socketOptions: { connectTimeout: 5000, readTimeout: 15000 },
  });

  await client.connect();
  const columns = await client.execute(
    "SELECT column_name, type FROM system_schema.columns WHERE keyspace_name = 'upg' AND table_name = 'users'",
  );
  const sample = await client.execute(
    'SELECT id, email, pin, password FROM users LIMIT 5',
  );
  const all = await client.execute('SELECT password FROM users');

  let encrypted = 0;
  let plain = 0;
  let empty = 0;
  for (const row of all.rows) {
    const password = row.password;
    if (password == null || password === '') {
      empty += 1;
    } else if (String(password).startsWith('enc:v1:')) {
      encrypted += 1;
    } else {
      plain += 1;
    }
  }

  console.log(
    JSON.stringify({
      columns: columns.rows.map((row) => row.column_name + ':' + row.type),
      total: all.rowLength,
      encrypted,
      plain,
      empty,
      sample: sample.rows.map((row) => ({
        hasEmail: Boolean(row.email),
        hasPin: Boolean(row.pin),
        passwordEncrypted: String(row.password || '').startsWith('enc:v1:'),
        passwordEmpty: row.password == null || row.password === '',
      })),
    }),
  );

  client.shutdown();
}

main().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
