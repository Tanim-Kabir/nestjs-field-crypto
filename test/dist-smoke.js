const {
  FieldCryptoService,
  Crypto,
  getValueKind,
  isEncryptedValue,
  Encrypted,
  EncryptedFieldRegistry,
  CassandraCryptoWrap,
  FieldCryptoInterceptor,
  CryptoModule,
  Decrypt,
} = require('../dist');
const { of } = require('rxjs');

class UserTableEntity {}
Encrypted('password')(UserTableEntity.prototype, 'password');

class HmacTestEntity {}
Encrypted({ type: 'test_nid', hmacField: 'test_hmac' })(
  HmacTestEntity.prototype,
  'test_nid',
);

async function main() {
  process.env.FIELD_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString('base64');
  EncryptedFieldRegistry.reset();
  EncryptedFieldRegistry.registerEntity(UserTableEntity);
  EncryptedFieldRegistry.registerEntity(HmacTestEntity);

  const service = new FieldCryptoService();
  const passwordCipher = service.encrypt('12345', 'password');
  const nidCipher = service.encrypt('1234567890', 'nid');
  const hmac = service.hmacNid('1234567890');

  if (service.decrypt(passwordCipher, 'password') !== '12345') {
    throw new Error('password round-trip failed');
  }
  if (service.decrypt(nidCipher, 'nid') !== '1234567890') {
    throw new Error('nid round-trip failed');
  }
  const dtoCipher = service.encryptValue('dto-secret');
  if (service.decryptValue(dtoCipher) !== 'dto-secret') {
    throw new Error('DTO master-key round-trip failed');
  }
  const typedDtoCipher = service.encryptValue('secret-pass', 'password');
  if (service.decryptValue(typedDtoCipher, 'password') !== 'secret-pass') {
    throw new Error('DTO type-key round-trip failed');
  }
  const staticDtoCipher = Crypto.encryptValue('dto-secret');
  if (Crypto.decryptValue(staticDtoCipher) !== 'dto-secret') {
    throw new Error('static DTO master-key round-trip failed');
  }
  const staticTypedCipher = FieldCryptoService.encryptValue(
    'secret-pass',
    'password',
  );
  if (FieldCryptoService.decryptValue(staticTypedCipher, 'password') !== 'secret-pass') {
    throw new Error('static DTO type-key round-trip failed');
  }
  const numberCipher = service.encryptValue(12345);
  if (service.decryptValue(numberCipher) !== 12345) {
    throw new Error('DTO number round-trip failed');
  }
  if (getValueKind(numberCipher) !== 'encrypted' || getValueKind(12345) !== 'number') {
    throw new Error('getValueKind did not classify encrypted and number values');
  }
  if (!Crypto.isEncryptedValue(numberCipher) || isEncryptedValue(12345)) {
    throw new Error('isEncryptedValue did not detect DTO ciphertext');
  }
  if (hmac !== service.hmacNid('1234567890')) {
    throw new Error('hmac is not stable');
  }

  const customCipher = service.encrypt('ACC-100', 'account_no');
  if (service.decrypt(customCipher, 'account_no') !== 'ACC-100') {
    throw new Error('custom type round-trip failed');
  }

  let typeMismatchMessage = '';
  try {
    service.decrypt(passwordCipher, 'account_no', 'password');
  } catch (error) {
    typeMismatchMessage = error && error.message;
  }
  if (
    typeMismatchMessage !==
    'Encryption type "account_no" must match the column name "password".'
  ) {
    throw new Error('type/column mismatch did not throw the package message');
  }

  const tampered = String(passwordCipher).slice(0, -2) + 'aa';
  let tamperMessage = '';
  try {
    service.decryptRecord(
      { password: tampered },
      [{ property: 'password', type: 'password' }],
      'users',
    );
  } catch (error) {
    tamperMessage = error && error.message;
  }
  if (
    tamperMessage !==
    `Cannot decrypt "password". The ciphertext was changed or cannot be opened with this key. Ciphertext: ${tampered}. Table: users.`
  ) {
    throw new Error('tampered decrypt did not include the ciphertext and table');
  }

  const store = [];
  const Model = function (value) {
    Object.assign(this, value);
  };
  Model.prototype.saveAsync = async function () {
    store.push({ ...this });
    return this;
  };
  Model.findOneAsync = async () => store[0];
  Model.get_table_name = () => 'users';

  const wrap = new CassandraCryptoWrap(service);
  wrap.wrapModel(Model, undefined, UserTableEntity);
  const instance = new Model({
    id: 'user-1',
    password: '12345',
  });
  await instance.saveAsync();
  if (!String(store[0].password).startsWith('enc:v1:')) {
    throw new Error('users.password was not encrypted');
  }
  if (instance.password !== '12345') {
    throw new Error('in-memory password was not restored');
  }

  class UsersController {}
  UsersController.prototype.list = function list() {};
  UsersController.prototype.closed = function closed() {};
  Decrypt(['password'])(UsersController.prototype, 'list', {
    value: UsersController.prototype.list,
    writable: true,
    enumerable: false,
    configurable: true,
  });

  const interceptor = new FieldCryptoInterceptor(service);
  const closed = await interceptor
    .intercept(
      {
        getType: () => 'http',
        getHandler: () => UsersController.prototype.closed,
        getClass: () => UsersController,
        switchToHttp: () => ({
          getRequest: () => ({ originalUrl: '/api/v1/users' }),
        }),
      },
      { handle: () => of({ password: passwordCipher }) },
    )
    .toPromise();

  if (closed.password !== passwordCipher) {
    throw new Error('interceptor decrypted a response without @Decrypt');
  }

  const decrypted = await interceptor
    .intercept(
      {
        getType: () => 'http',
        getHandler: () => UsersController.prototype.list,
        getClass: () => UsersController,
        switchToHttp: () => ({
          getRequest: () => ({ originalUrl: '/api/v1/users' }),
        }),
      },
      { handle: () => of({ password: passwordCipher }) },
    )
    .toPromise();

  if (decrypted.password !== '12345') {
    throw new Error('interceptor did not decrypt @Decrypt fields');
  }
  if (!CryptoModule) {
    throw new Error('CryptoModule export missing');
  }

  console.log(
    JSON.stringify({
      node: process.version,
      hmac,
      passwordEncrypted: String(passwordCipher).startsWith('enc:v1:'),
      usersPasswordRoundTrip: true,
      interceptorDecrypt: true,
    }),
  );
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
