const { auth, Client, types } = require('cassandra-driver');
const { FieldCryptoService, EncryptedFieldRegistry, Encrypted } = require('../dist');
const fs = require('fs');
const http = require('http');
const path = require('path');

class UserTableEntity {}
Encrypted('password')(UserTableEntity.prototype, 'password');

function request(method, path, body) {
  const payload = body ? JSON.stringify(body) : null;
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: 4000,
        path,
        method,
        headers: payload
          ? {
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(payload),
            }
          : {},
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => {
          data += chunk;
        });
        res.on('end', () => {
          resolve({ status: res.statusCode, body: data });
        });
      },
    );
    req.on('error', reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

async function waitForHealth() {
  for (let i = 0; i < 30; i += 1) {
    try {
      const result = await request('GET', '/api/v1/health/ready');
      if (result.status === 200) {
        return;
      }
    } catch (error) {
      // Server is still starting.
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error('upgauth did not become ready on port 4000');
}

async function main() {
  await waitForHealth();

  const client = new Client({
    contactPoints: ['192.168.8.201'],
    keyspace: 'upg',
    authProvider: new auth.PlainTextAuthProvider('cassandra', 'cassandra'),
    socketOptions: { connectTimeout: 10000, readTimeout: 20000 },
  });
  await client.connect();

  const envText = fs.readFileSync(
    path.join(__dirname, '../../upgauth/.env'),
    'utf8',
  );
  const keyLine = envText
    .split(/\r?\n/)
    .find((line) => line.startsWith('FIELD_ENCRYPTION_KEY='));
  process.env.FIELD_ENCRYPTION_KEY = keyLine
    ? keyLine.slice('FIELD_ENCRYPTION_KEY='.length).trim()
    : '';
  EncryptedFieldRegistry.reset();
  EncryptedFieldRegistry.registerEntity(UserTableEntity);
  const crypto = new FieldCryptoService();

  const id = types.Uuid.random();
  const email = `crypto.query.${Date.now()}@example.com`;
  const pin = `cq${String(Date.now()).slice(-8)}`;
  const password = 'QueryOption123';

  await client.execute(
    'INSERT INTO users (id, email, pin, name, password, is_active, force_password_change) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [id, email, pin, 'Crypto Query Test', password, true, false],
    { prepare: true },
  );

  const plainLogin = await request('POST', '/api/v1/account/login', {
    email,
    password,
  });

  const encryptedPassword = String(crypto.encrypt(password, 'password'));
  await client.execute(
    'UPDATE users SET password = ? WHERE id = ?',
    [encryptedPassword, id],
    { prepare: true },
  );

  const stored = await client.execute(
    'SELECT password FROM users WHERE id = ?',
    [id],
    { prepare: true },
  );

  const encryptedLogin = await request('POST', '/api/v1/account/login', {
    email,
    password,
  });

  await client.execute('DELETE FROM users WHERE id = ?', [id], { prepare: true });
  client.shutdown();

  const summary = {
    plainLoginStatus: plainLogin.status,
    storedEncrypted: String(stored.first().password).startsWith('enc:v1:'),
    encryptedLoginStatus: encryptedLogin.status,
    encryptedLoginHasToken: encryptedLogin.body.includes('access_token'),
  };

  console.log(JSON.stringify(summary));
  if (
    summary.plainLoginStatus !== 200 ||
    !summary.storedEncrypted ||
    summary.encryptedLoginStatus !== 200 ||
    !summary.encryptedLoginHasToken
  ) {
    process.exit(1);
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
