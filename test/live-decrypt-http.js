const path = require('path');
const http = require('http');

module.paths.push(path.join(__dirname, '../../upgauth/node_modules'));
module.paths.push(path.join(__dirname, '../node_modules'));

require('reflect-metadata');
require('@nestjs/platform-express');

const { Controller, Get, Module } = require('@nestjs/common');
const { NestFactory } = require('@nestjs/core');
const {
  CryptoModule,
  Decrypt,
  Encrypted,
  EncryptedFieldRegistry,
  FieldCryptoService,
} = require('../dist');

process.env.FIELD_ENCRYPTION_KEY = Buffer.alloc(32, 17).toString('base64');

class UserTableEntity {
  password;
}
Encrypted('password')(UserTableEntity.prototype, 'password');
EncryptedFieldRegistry.registerEntity(UserTableEntity);

const crypto = new FieldCryptoService();
const encryptedPassword = String(crypto.encrypt('12345', 'password'));
const encryptedNid = String(crypto.encrypt('1234567890', 'nid'));

class TestController {
  closed() {
    return {
      password: encryptedPassword,
      nid: encryptedNid,
    };
  }

  open() {
    return {
      password: encryptedPassword,
      nid: encryptedNid,
    };
  }
}

Get('closed')(
  TestController.prototype,
  'closed',
  Object.getOwnPropertyDescriptor(TestController.prototype, 'closed'),
);
Get('open')(
  TestController.prototype,
  'open',
  Object.getOwnPropertyDescriptor(TestController.prototype, 'open'),
);
Decrypt(['password'])(
  TestController.prototype,
  'open',
  Object.getOwnPropertyDescriptor(TestController.prototype, 'open'),
);
Controller()(TestController);

class AppModule {}
Module({
  imports: [CryptoModule],
  controllers: [TestController],
})(AppModule);

function request(port, pathName) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: pathName,
        method: 'GET',
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => {
          data += chunk;
        });
        res.on('end', () => {
          resolve({ status: res.statusCode, body: JSON.parse(data) });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  const app = await NestFactory.create(AppModule, { logger: false });
  await app.listen(4011);

  try {
    const closed = await request(4011, '/closed');
    const open = await request(4011, '/open');
    const summary = {
      closedStatus: closed.status,
      closedPasswordEncrypted: closed.body.password === encryptedPassword,
      closedNidEncrypted: closed.body.nid === encryptedNid,
      openStatus: open.status,
      openPasswordPlaintext: open.body.password === '12345',
      openNidStillEncrypted: open.body.nid === encryptedNid,
    };
    console.log(JSON.stringify(summary));
    if (
      summary.closedStatus !== 200 ||
      !summary.closedPasswordEncrypted ||
      !summary.closedNidEncrypted ||
      summary.openStatus !== 200 ||
      !summary.openPasswordPlaintext ||
      !summary.openNidStillEncrypted
    ) {
      process.exit(1);
    }
  } finally {
    await app.close();
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
