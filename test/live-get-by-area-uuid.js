const { auth, Client, types } = require('cassandra-driver');
const { FieldCryptoService, EncryptedFieldRegistry, Encrypted } = require('../dist');
const fs = require('fs');
const http = require('http');
const path = require('path');

class UserTableEntity {}
Encrypted('password')(UserTableEntity.prototype, 'password');

function request(method, urlPath, body, token) {
  const payload = body ? JSON.stringify(body) : null;
  return new Promise((resolve, reject) => {
    const headers = {};
    if (payload) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: 4000,
        path: urlPath,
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

function readEncryptionKey() {
  const envText = fs.readFileSync(
    path.join(__dirname, '../../upgauth/.env'),
    'utf8',
  );
  const keyLine = envText
    .split(/\r?\n/)
    .find((line) => line.startsWith('FIELD_ENCRYPTION_KEY='));
  return keyLine ? keyLine.slice('FIELD_ENCRYPTION_KEY='.length).trim() : '';
}

function inspectIds(payload) {
  const rows = Array.isArray(payload?.resultset)
    ? payload.resultset
    : Array.isArray(payload)
      ? payload
      : [];
  const sample = rows[0] || null;
  return {
    rowCount: rows.length,
    idType: sample ? typeof sample.id : null,
    roleIdType: sample ? typeof sample.role_id : null,
    idIsUuidString:
      sample && typeof sample.id === 'string'
        ? /^[0-9a-f-]{36}$/i.test(sample.id)
        : false,
    roleIdIsUuidString:
      sample && typeof sample.role_id === 'string'
        ? /^[0-9a-f-]{36}$/i.test(sample.role_id)
        : sample && sample.role_id == null,
  };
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

  process.env.FIELD_ENCRYPTION_KEY = readEncryptionKey();
  EncryptedFieldRegistry.reset();
  EncryptedFieldRegistry.registerEntity(UserTableEntity);
  const crypto = new FieldCryptoService();

  const id = types.Uuid.random();
  const email = `crypto.uuid.${Date.now()}@example.com`;
  const pin = `cu${String(Date.now()).slice(-8)}`;
  const password = 'UuidCheck123';

  await client.execute(
    'INSERT INTO users (id, email, pin, name, password, is_active, force_password_change) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [id, email, pin, 'Crypto UUID Test', password, true, false],
    { prepare: true },
  );

  const login = await request('POST', '/api/v1/account/login', {
    email,
    password,
  });
  let token = null;
  try {
    const parsed = JSON.parse(login.body);
    token = parsed?.result?.access_token || parsed?.access_token || null;
  } catch (error) {
    token = null;
  }

  const api = await request(
    'GET',
    '/api/v1/users/filter/get-by-area?cohort_id=f6ad579c-75b0-4991-bd06-8ee71c052251&area_filter_type=zone&area_filter_value=96cdb2ed-cf30-45f1-9b38-d62957a181cf',
    null,
    token,
  );

  await client.execute('DELETE FROM users WHERE id = ?', [id], { prepare: true });
  client.shutdown();

  let parsedApi = null;
  try {
    parsedApi = JSON.parse(api.body);
  } catch (error) {
    parsedApi = null;
  }

  const summary = {
    loginStatus: login.status,
    apiStatus: api.status,
    ...inspectIds(parsedApi),
  };
  console.log(JSON.stringify(summary));

  if (summary.loginStatus !== 200 || summary.apiStatus !== 200) {
    process.exit(1);
  }
  if (
    summary.rowCount > 0 &&
    (summary.idType !== 'string' || summary.roleIdType !== 'string')
  ) {
    process.exit(1);
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
