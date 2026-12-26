const { Client } = require('cassandra-driver');

async function probe(host) {
  const client = new Client({
    contactPoints: [host],
    credentials: { username: 'cassandra', password: 'cassandra' },
    keyspace: 'upg',
  });

  try {
    await client.connect();
    const users = await client.execute(
      'SELECT id, email, password FROM users LIMIT 1',
    );
    console.log(
      JSON.stringify({
        host,
        connected: true,
        usersSampled: users.rowLength,
        passwordLooksEncrypted: Boolean(
          users.first() &&
            String(users.first().password || '').startsWith('enc:v1:'),
        ),
      }),
    );
  } catch (error) {
    console.log(
      JSON.stringify({
        host,
        connected: false,
        error: error.message,
      }),
    );
  } finally {
    client.shutdown();
  }
}

(async () => {
  await probe('192.168.8.201');
  await probe('127.0.0.1');
})();
