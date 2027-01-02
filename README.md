# nestjs-field-crypto

NestJS library for field-level encryption. Mark entity properties with `@Encrypted()`, store AES-256-GCM ciphertext in Cassandra, and decrypt only the fields a service or API endpoint explicitly requests.

Ciphertext format, Cassandra wrap, and the response interceptor follow the original field-encryption design. The encryption type must match the column name.

## Features

- AES-256-GCM with a random 12-byte IV and 16-byte authentication tag
- Ciphertext format: `enc:v1:<base64(iv || tag || ciphertext)>`
- Per-column keys derived from one master key with HKDF-SHA256. The encryption type must match the column name
- `@Encrypted()` decorator as the only encrypt trigger
- Cassandra write encryption through `@iaminfinity/express-cassandra`
- Query-option decrypt for service reads that need plaintext
- HMAC lookup rewrite when any decorated field declares `hmacField`
- HTTP response interceptor that decrypts only fields listed by `@Decrypt([...])` on the endpoint
- Legacy plaintext values are returned unchanged
- Node.js 14 through current releases. Node 14 uses the built-in HKDF fallback because `crypto.hkdfSync` is unavailable there

## Install

```bash
npm install nestjs-field-crypto
```

Local install from this workspace:

```bash
npm install file:../nestjs-field-crypto
```

Peer dependencies:

- `@nestjs/common` >= 7
- `@nestjs/core` >= 7
- `rxjs` >= 6
- `reflect-metadata` >= 0.1.13
- `@nestjs/config` >= 0.6, optional if `FIELD_ENCRYPTION_KEY` is already in `process.env`
- `@iaminfinity/express-cassandra` >= 6, optional if the Cassandra wrap is unused

## Configuration guide

### 1. Set the master key

```env
FIELD_ENCRYPTION_KEY=<32-byte base64 key>
```

`FieldCryptoService` reads `FIELD_ENCRYPTION_KEY` from Nest `ConfigService` or `process.env`.

Accepted key forms:

- 32-byte base64
- 32-byte utf8
- any other non-empty string, hashed with SHA-256 to 32 bytes

If the key is missing, encryption stays disabled and values pass through unchanged.

Generate a key:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

Every service that reads the same encrypted column must use the same master key.

### 2. Import `CryptoModule`

```ts
import { Module } from '@nestjs/common';
import { CryptoModule } from 'nestjs-field-crypto';

@Module({
  imports: [CryptoModule],
})
export class AppModule {}
```

`CryptoModule` is global. It registers:

- `FieldCryptoService`
- `CassandraCryptoBootstrap`
- `FieldCryptoInterceptor` as `APP_INTERCEPTOR`

Import it after the Cassandra database module so models can be wrapped at bootstrap.

### 3. Mark encrypted entity fields

```ts
import { Column, Entity } from '@iaminfinity/express-cassandra';
import { Encrypted } from 'nestjs-field-crypto';

@Entity({ table_name: 'users', key: ['id'] })
export class UserEntity {
  @Column({ type: 'text' })
  @Encrypted('password')
  password: string;
}
```

Any field that needs equality lookup can declare its own HMAC column:

```ts
@Column({ type: 'text' })
@Encrypted({ type: 'nid', hmacField: 'nid_hmac' })
nid: string;

@Column({ type: 'text' })
nid_hmac: string;

@Column({ type: 'text' })
@Encrypted({ type: 'password', hmacField: 'hmac_password' })
password: string;

@Column({ type: 'text' })
hmac_password: string;
```

Date-of-birth fields use the column name as the type:

```ts
@Column({ type: 'text' })
@Encrypted('participant_birth_date')
participant_birth_date: Date;
```

The type string must match the column name. `@Encrypted('password')` is valid on `password`. `@Encrypted('nid')` on `participant_nid` throws. A column named `password` is encrypted only when it has `@Encrypted()`.

Encrypted columns must be stored as `text`, because ciphertext is a string. The HMAC column is a separate `text` column that you add to the table and entity. The package writes the HMAC on save and update when the original field is present. It does not create the column.

## Available options

### Environment

| Name | Required | Description |
|---|---|---|
| `FIELD_ENCRYPTION_KEY` | Yes, to enable encryption | Master key used directly for DTO value encryption, and to derive one AES key and one HMAC key for each decorator type |

### `@Encrypted()` decorator

| Form | Meaning |
|---|---|
| `@Encrypted('password')` | Encrypt the `password` column with the `password` key |
| `@Encrypted('account_no')` | Encrypt the `account_no` column with the `account_no` key |
| `@Encrypted({ type: 'nid', hmacField: 'nid_hmac' })` | Encrypt the `nid` column and write `nid_hmac` on save/update |
| `@Encrypted({ type: 'password', hmacField: 'hmac_password' })` | Encrypt the `password` column and write `hmac_password` on save/update |

Only decorated properties are encrypted. A column named `password` or `nid` stays plaintext unless it has the decorator. The type must equal the property name. A mismatch throws `Encryption type "nid" must match the column name "participant_nid".`

### DTO value encryption

Use `encryptValue()` and `decryptValue()` when you only need to encrypt one string from a DTO. This path does not use HMAC or Cassandra wrap.

If `type` is omitted, the master key from `FIELD_ENCRYPTION_KEY` is used. If `type` is passed, the value is encrypted and decrypted with that type key, for example `password` or `nid`.

```ts
import { FieldCryptoService } from 'nestjs-field-crypto';

constructor(private readonly crypto: FieldCryptoService) {}

encryptDtoSecret(dto: { secret: string }) {
  return {
    ...dto,
    secret: this.crypto.encryptValue(dto.secret),
  };
}

decryptDtoSecret(dto: { secret: string }) {
  return {
    ...dto,
    secret: this.crypto.decryptValue(dto.secret),
  };
}

encryptDtoPassword(dto: { password: string }) {
  return {
    ...dto,
    password: this.crypto.encryptValue(dto.password, 'password'),
  };
}

decryptDtoPassword(dto: { password: string }) {
  return {
    ...dto,
    password: this.crypto.decryptValue(dto.password, 'password'),
  };
}
```

`encryptValue('dto-secret')` returns `enc:v1:...`. `decryptValue()` restores the original string, number, or boolean. Use the same optional `type` on encrypt and decrypt. A wrong key throws `FieldCryptoError` with the failed ciphertext.

Use `getValueKind()` to see whether a value is encrypted, a string, a number, or another kind:

```ts
import { getValueKind } from 'nestjs-field-crypto';

getValueKind(dto.secret); // 'encrypted' | 'string' | 'number' | 'boolean' | 'empty' | 'other'
```

`Crypto.getValueKind()` and `FieldCryptoService.getValueKind()` are the same check.

`Crypto.isEncryptedValue(user.password)` returns `true` when the value is `enc:v1:` ciphertext. The standalone `isEncryptedValue()` function does the same check.

A DTO, helper, or other class can call the same methods without constructor injection:

```ts
import { Crypto } from 'nestjs-field-crypto';

encryptDtoSecret(dto: { secret: string }) {
  return {
    ...dto,
    secret: Crypto.encryptValue(dto.secret),
  };
}

decryptDtoSecret(dto: { secret: string }) {
  return {
    ...dto,
    secret: Crypto.decryptValue(dto.secret),
  };
}

encryptDtoPassword(dto: { password: string }) {
  return {
    ...dto,
    password: Crypto.encryptValue(dto.password, 'password'),
  };
}
```

`FieldCryptoService.encryptValue()` and `FieldCryptoService.decryptValue()` are the same static calls. After `CryptoModule` starts, they use the Nest `FieldCryptoService` instance. Before that, they read `FIELD_ENCRYPTION_KEY` from `process.env`.

### Field crypto types

The type is the column name. Same column name shares keys. Different column names use different keys.

| Column / type | AES HKDF info | HMAC HKDF info |
|---|---|---|
| `password` | `aes:password` | `hmac:password` |
| `nid` | `aes:nid` | `hmac:nid` |
| `dob` | `aes:dob` | `hmac:dob` |
| any other column, for example `account_no` | `aes:account_no` | `hmac:account_no` |

HKDF salt is `nestjs-field-crypto-v1`. Each column name gets its own AES key and HMAC key.

### Runtime behavior

| Stage | Behavior |
|---|---|
| HTTP request | Body stays plaintext. The interceptor does not encrypt or decrypt requests |
| Cassandra save/update | Decorated fields are encrypted immediately before the write. The in-memory instance is restored to plaintext after save |
| Cassandra find/stream/eachRow | Decorated fields stay `enc:v1:` unless the query asks to decrypt them. Pass `{ decrypt: ['password'] }` to decrypt listed fields, or `{ decrypt: true }` to decrypt every decorated field |
| HMAC query | A lookup on a field that declares `hmacField` is rewritten to that HMAC column. `{ nid: '123' }` becomes `{ nid_hmac: '<hmac>' }`. `{ password: '12345' }` becomes `{ hmac_password: '<hmac>' }`. Materialized view names are left unchanged, so a view lookup must pass the view keyed by the HMAC column. An empty HMAC result falls back to the original plaintext query. HMAC matching decrypts the stored value with that field's own type and still returns the stored ciphertext unless the query asked to decrypt |
| HTTP response | The interceptor decrypts a field only when the controller method or class has `@Decrypt(['field_name'])`. Endpoints without that decorator keep encrypted values. Nested listed fields are decrypted. Cassandra UUID values are left intact so they still serialize as strings |

### Query decrypt options

Cassandra reads accept a `decrypt` option. The option is removed before the query is sent to Cassandra.

| `decrypt` value | Result after the query returns |
|---|---|
| omitted, `false`, or `[]` | Leave decorated fields encrypted |
| `['password']` | Decrypt only the listed fields. Other decorated fields stay `enc:v1:` |
| `true` | Decrypt every decorated field on that model |

```ts
const user = await this.userRepo.findOne(
  { email },
  { decrypt: ['password'] },
);
```

Login and other service comparisons should request the fields they need in plaintext.

### Endpoint `@Decrypt()` decorator

Put `@Decrypt(['field_name'])` on the controller method, next to `@Get()`, `@Post()`, or the other route decorator. The interceptor then decrypts only those response fields.

```ts
@Get('userDetails/:userId')
@Decrypt(['password'])
async getUserDetailsById(@Param('userId') userId: string) {
  return this.usersService.getUserDetailsById(userId);
}
```

A class-level `@Decrypt(['nid'])` applies to every method on that controller unless a method declares its own list. An endpoint without `@Decrypt()` returns encrypted values unchanged.

### Response interceptor skip paths

The interceptor skips URLs containing:

- `/health`
- `/docs`

### Public exports

```ts
import {
  CryptoModule,
  Encrypted,
  Decrypt,
  EncryptedFieldRegistry,
  FieldCryptoService,
  Crypto,
  getValueKind,
  isEncryptedValue,
  FieldCryptoError,
  FieldCryptoInterceptor,
  CassandraCryptoWrap,
  FieldCryptoQueryOptions,
} from 'nestjs-field-crypto';
```

## Example: users password

```ts
// users.password is decorated with @Encrypted('password')

const user = await this.userRepo
  .findOne({ email }, { decrypt: ['password'] })
  .toPromise();
// user.password is plaintext here

if (user.password !== loginDto.password) {
  throw new UnauthorizedException();
}
```

Cassandra stores `enc:v1:...`. Login compares plaintext.

## Errors

Crypto failures throw `FieldCryptoError` with a short message.

| Situation | What happens |
|---|---|
| Empty type, for example `@Encrypted('')` | `Encryption type is required. Example: @Encrypted("password").` |
| Type does not match the column name | `Encryption type "nid" must match the column name "participant_nid".` |
| Decrypt asked, and the ciphertext was changed in the database | `Cannot decrypt "password". The ciphertext was changed or cannot be opened with this key. Ciphertext: enc:v1:.... Table: users.` |
| Decrypt asked, and the stored value is not valid `enc:v1` data | `Cannot decrypt "password". The stored value is not valid enc:v1 ciphertext. Ciphertext: enc:v1:abc. Table: users.` |
| `FIELD_ENCRYPTION_KEY` is missing | Encryption stays disabled and values pass through unchanged |

The type cannot be changed to a different name on the same column. That decorator throws before any encrypt or decrypt runs.

If the encrypted text in the database is edited, or the stored value is not valid `enc:v1` data, decrypt throws and includes the failed ciphertext and the table name. Search that table for the ciphertext to find the row. Reads that did not ask to decrypt still return the stored `enc:v1:` string.

## Example: NID HMAC lookup

```ts
const rows = await this.participantModel.findAsync(
  { nid: '1234567890' },
  { decrypt: ['nid'] },
);
// wrap rewrites the query to nid_hmac. Pass decrypt when the service needs plaintext nid.
// If this lookup uses a materialized view, pass the view keyed by nid_hmac.
```

## Node 14 notes

- Compile target is ES2017
- `crypto.hkdfSync` is used when present
- Node 14 uses the HMAC HKDF fallback in `field-crypto.utils.ts`
- NestJS 7 and RxJS 6 are supported

## Tests

```bash
npm install --legacy-peer-deps
npm test
npm run build
npm run test:smoke
```

`npm test` covers decorator registration, AES-256-GCM, HMAC rewrite, Cassandra wrap, users password encryption, the `test_hmac` column, `@Decrypt()` response fields, interceptor skip paths, and a live Cassandra check. The live check uses temporary tables when `CASSANDRA_KEYSPACE` is set and `CASSANDRA_HOST` is reachable.

## License

MIT. See [LICENSE](LICENSE).
