const { auth, Client, types } = require('cassandra-driver');
const { FieldCryptoService, EncryptedFieldRegistry, Encrypted } = require('../dist');
const fs = require('fs');
const http = require('http');
const path = require('path');

class UserTableEntity {}
Encrypted('password')(UserTableEntity.prototype, 'password');

function request(method, pathName, body, token) {
  const payload = body ? JSON.stringify(body) : null;
  const headers = {};
  if (payload) {
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = Buffer.byteLength(payload);
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: 4000,
        path: pathName,
        method,
        headers,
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
  for (let i = 0; i < 40; i += 1) {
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

function parseBody(result) {
  try {
    return JSON.parse(result.body);
  } catch (error) {
    return result.body;
  }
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
  const email = `crypto.decrypt.${Date.now()}@example.com`;
  const pin = `cd${String(Date.now()).slice(-8)}`;
  const password = 'DecryptOption123';
  const encryptedPassword = String(crypto.encrypt(password, 'password'));

  await client.execute(
    'INSERT INTO users (id, email, pin, name, password, is_active, force_password_change) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [id, email, pin, 'Crypto Decrypt Test', encryptedPassword, true, false],
    { prepare: true },
  );

  try {
    const login = await request('POST', '/api/v1/account/login', {
      email,
      password,
    });
    const loginBody = parseBody(login);
    const token =
      loginBody?.access_token ||
      loginBody?.data?.access_token ||
      loginBody?.result?.access_token;

    const details = token
      ? await request(
          'GET',
          `/api/v1/users/userDetails/${id.toString()}`,
          null,
          token,
        )
      : { status: 0, body: '' };
    const detailsBody = parseBody(details);
    const detailUser = detailsBody?.data || detailsBody?.result || detailsBody;
    const returnedPassword = detailUser?.password;

    const summary = {
      loginStatus: login.status,
      loginHasToken: Boolean(token),
      detailsStatus: details.status,
      detailsPasswordStillEncrypted:
        typeof returnedPassword === 'string' &&
        returnedPassword.startsWith('enc:v1:'),
      detailsPasswordPlaintext: returnedPassword === password,
      detailsHasPasswordField: returnedPassword !== undefined,
    };

    console.log(JSON.stringify(summary));
    if (
      summary.loginStatus !== 200 ||
      !summary.loginHasToken ||
      summary.detailsStatus !== 200 ||
      summary.detailsPasswordPlaintext
    ) {
      process.exit(1);
    }
  } finally {
    await client.execute('DELETE FROM users WHERE id = ?', [id], {
      prepare: true,
    });
    client.shutdown();
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
