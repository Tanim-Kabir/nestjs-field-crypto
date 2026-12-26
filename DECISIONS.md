# Decisions for review

These choices were made while creating the local `nestjs-field-crypto` package.

1. **Package name** is `nestjs-field-crypto`, as requested. The original upgauth `@upg/crypto` / `libs/crypto` work was later stashed, and upgauth now imports the package directly.

2. **Source parity.** Package `src/*.ts` runtime files are copied from `upgauth/libs/crypto/src`. Specs that already existed in upgauth were copied too. Extra package tests live under `test/` so the runtime sources stay aligned.

3. **upgauth consumption.** upgauth installs `nestjs-field-crypto` from `file:../nestjs-field-crypto` and imports `CryptoModule` and `@Encrypted()` from `nestjs-field-crypto`. The local `@upg/crypto` library is stored in `stash@{0}` as `upgauth @upg/crypto local library`.

4. **No `CryptoModule.forRoot()` yet.** The current upgauth library reads `FIELD_ENCRYPTION_KEY` from env/`ConfigService`. That same configuration surface was kept so the package matches upgauth exactly.

5. **Query-option decrypt API.** Reads accept `{ decrypt: ['password'] }`, `{ decrypt: false }`, or `{ decrypt: [] }`. If `decrypt` is omitted, every decorated field is still decrypted so existing services keep seeing plaintext. upgauth login and pin/email lookups now pass `{ decrypt: ['password'] }`.

6. **Cassandra wrap symbols** still use the `upg.fieldCrypto.*` `Symbol.for` keys from the upgauth library. Changing them would break parity with the current upgauth sources.

7. **HKDF salt and info strings** remain `upg-field-encryption-v1`, `upg:aes:*`, and `upg:hmac:nid` so ciphertext produced by upgauth and the package stay interchangeable.

8. **Users table HMAC.** `upg.users` has no HMAC column. Password encryption is tested against a users-shaped model. HMAC is tested with a dedicated `test_nid` / `test_hmac` column on a test entity, matching the requested “test HMAC column”.

9. **Live Cassandra.** The configured host `192.168.8.201:9042` was unreachable during packaging. Live users-table checks are attempted and skipped with a recorded reason when Cassandra is down. Local wrap tests still cover users password encryption and HMAC rewrite.

10. **Node support.** `engines.node` is `>=14`. The package compiles to ES2017. Node 14 uses the existing HKDF fallback. Jest suites passed on Node 14.21.3 and 16.20.2. Compiled `dist` smoke tests passed on Node 14.21.3, 16.20.2, 18.20.8, 20.19.5, 22.23.4, 24.22.1, and 25.2.1. NID HMAC output was identical on every one of those versions.

11. **License.** The package is `UNLICENSED`, matching upgauth, until a public license is chosen.

12. **Peer Nest range.** Peers start at Nest 7 because that is the upgauth stack. Newer Nest versions are allowed by `>=7`, but they were not separately certified in this pass.

13. **Install flags.** Package and upgauth installs used `--legacy-peer-deps` because `@iaminfinity/express-cassandra@6.0.0` still peers Nest `^6`, while this package and upgauth use Nest 7.

14. **upgauth now boots from `nestjs-field-crypto`.** After the `@upg/crypto` stash, `CryptoModule` and `@Encrypted()` are imported from `nestjs-field-crypto`. The installed package is exercised by `src/users/nestjs-field-crypto.package.spec.ts`.

15. **Live Cassandra retry.** Rechecked `192.168.8.201:9042` (timeout), `127.0.0.1:9042` (connection refused), and the commented stage/training hosts from upgauth `.env` (timeout). No local Cassandra service, process, Docker, or WSL instance was available. Live users-table reads and temporary HMAC tables therefore could not run. In-memory users and `test_hmac` tests still cover the same wrap, encrypt, decrypt, and lookup behavior.

16. **No automatic Cassandra install.** A local Cassandra cluster was not installed on this machine. That would change the developer environment beyond the requested package work.

17. **Node verification.** Jest suites: 19 tests passed on Node 14.21.3 and Node 16.20.2. Dist smoke tests passed on Node 14 through Node 25.2.1, with the same NID HMAC on every version.

18. **cassandra-driver version.** Live tests use `cassandra-driver@3.6.0`, the same version already present in upgauth. `cassandra-driver@4.10.0` requires Node 20 and was rejected so the package can still be tested on Node 14.

19. **Live query-option verification.** After Cassandra became reachable, a temporary users-shaped table proved `{ decrypt: false }` returns `enc:v1:` and `{ decrypt: ['password'] }` returns plaintext. A disposable upgauth user logged in on `localhost:4000` with both a plaintext password and an `enc:v1:` password. Existing `users` rows were left unchanged.

20. **UUID serialization.** `decryptDeep` and `clonePlain` now leave Cassandra UUID/TimeUUID-like objects intact. Spreading those objects dropped `toJSON()` and made API fields such as `id` and `role_id` serialize as `{ buffer: ... }` instead of UUID strings.

21. **No automatic decrypt.** Cassandra reads now leave decorated fields encrypted unless the query passes `{ decrypt: ['field'] }` or `{ decrypt: true }`. The HTTP interceptor decrypts a response field only when the endpoint has `@Decrypt(['field'])`. upgauth login and password reset pass `{ decrypt: ['password'] }` so password comparison still sees plaintext. User list and detail endpoints do not use `@Decrypt(['password'])`, so they do not emit plaintext passwords.

22. **Type matches the column name.** `@Encrypted()` type must equal the property name. `@Encrypted('nid')` on `participant_nid` throws. A column named `password` is encrypted only when decorated. Any decorated field may declare `hmacField`. Save and update write that HMAC with the column key. Queries on the original field rewrite to the HMAC column. Columns named `password`, `nid`, and `dob` keep the previous AES HKDF infos, and a `nid` HMAC keeps `upg:hmac:nid`. Other columns use `upg:aes:<column>` and `upg:hmac:<column>`.

23. **Decrypt failures.** Tampered ciphertext, a different master key, or malformed `enc:v1` data throws `FieldCryptoError` and does not return ciphertext as plaintext when decrypt was requested. Those errors include the failed ciphertext and the table name so the row can be found manually. Reads that did not ask to decrypt still return the stored ciphertext.
