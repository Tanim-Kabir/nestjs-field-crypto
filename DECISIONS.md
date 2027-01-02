# Decisions for review

These choices were made while creating the `nestjs-field-crypto` package.

1. **Package name** is `nestjs-field-crypto`.

2. **Runtime sources** live under `src/`. Extra tests live under `test/`.

3. **No `CryptoModule.forRoot()` yet.** `FieldCryptoService` reads `FIELD_ENCRYPTION_KEY` from env or Nest `ConfigService`.

4. **Query-option decrypt API.** Reads accept `{ decrypt: ['password'] }`, `{ decrypt: false }`, or `{ decrypt: [] }`. If `decrypt` is omitted, decorated fields stay encrypted.

5. **Cassandra wrap symbols** use `nestjs-field-crypto.*` `Symbol.for` keys.

6. **HKDF salt and info strings** are `nestjs-field-crypto-v1`, `aes:<column>`, and `hmac:<column>`.

7. **Users table HMAC.** Password encryption is tested against a users-shaped model. HMAC is tested with a dedicated `test_nid` / `test_hmac` column on a test entity.

8. **Live Cassandra.** Live checks run only when `CASSANDRA_KEYSPACE` is set and `CASSANDRA_HOST` is reachable. They create temporary tables and do not read application tables.

9. **Node support.** `engines.node` is `>=14`. The package compiles to ES2017. Node 14 uses the HKDF fallback.

10. **License.** The package is MIT licensed. The license text is in `LICENSE`.

11. **Peer Nest range.** Peers start at Nest 7. Newer Nest versions are allowed by `>=7`.

12. **Install flags.** Installs used `--legacy-peer-deps` because `@iaminfinity/express-cassandra@6.0.0` still peers Nest `^6`, while this package uses Nest 7.

13. **cassandra-driver version.** Live tests use `cassandra-driver@3.6.0` so the package can still be tested on Node 14.

14. **UUID serialization.** `decryptDeep` and `clonePlain` leave Cassandra UUID/TimeUUID-like objects intact so API fields still serialize as UUID strings.

15. **No automatic decrypt.** Cassandra reads leave decorated fields encrypted unless the query passes `{ decrypt: ['field'] }` or `{ decrypt: true }`. The HTTP interceptor decrypts a response field only when the endpoint has `@Decrypt(['field'])`.

16. **Type matches the column name.** `@Encrypted()` type must equal the property name. Any decorated field may declare `hmacField`. Save and update write that HMAC with the column key. Queries on the original field rewrite to the HMAC column.

17. **Decrypt failures.** Tampered ciphertext, a different master key, or malformed `enc:v1` data throws `FieldCryptoError` and does not return ciphertext as plaintext when decrypt was requested. Those errors include the failed ciphertext and the table name.

18. **Cassandra connections.** The package does not open a database connection. Bootstrap wraps the default Cassandra `Connection` and any other loaded Cassandra connection objects it finds. Named connection tokens are not hardcoded.

19. **DTO value encryption.** `encryptValue()` and `decryptValue()` encrypt one DTO value. If `type` is omitted, they use the master key. If `type` is passed, they use that type key. They do not use HMAC or Cassandra wrap. `decryptValue()` restores a string, number, or boolean. Older ciphertext that stored only text still decrypts as a string.

20. **Static DTO encryption.** `Crypto.encryptValue()` / `Crypto.decryptValue()` and the matching `FieldCryptoService` static methods encrypt or decrypt one DTO value without constructor injection. They use the Nest `FieldCryptoService` instance after `CryptoModule` starts, or a default instance that reads `FIELD_ENCRYPTION_KEY` from `process.env`.

21. **Value kind.** `getValueKind()` reports whether a value is `encrypted`, `string`, `number`, `boolean`, `empty`, or `other`. `Crypto.isEncryptedValue()` is the standalone encrypted check.

22. **HMAC materialized views.** An HMAC lookup rewrites the query field to the HMAC column and leaves the caller's `materialized_view` unchanged. If that HMAC lookup is empty and the view cannot query the plaintext field, fallback uses a schema view that can, or drops the view and allows filtering.
