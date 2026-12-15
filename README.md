# keyway [![Build status for Keyway](https://app.travis-ci.com/sholladay/keyway.svg "Build Status")](https://app.travis-ci.com/sholladay/keyway "Builds")

> A minimal, opinionated interface to encrypt data with WebCrypto

Symmetric encryption of data using WebCrypto with [modern algorithms](https://wicg.github.io/webcrypto-modern-algos/). Each message gets its own unique key via HKDF + ChaCha20-Poly1305.

## Why?

 - Post-quantum safe due to the use of 256-bit symmetric keys.
 - Uses the most secure algorithms currently available on the web platform.
 - Prevents short-nonce and nonce-reuse mistakes.
 - Ensures consistent, safe usage through minimal API design.

## Install

```sh
npm install keyway
```

## Usage

Get it into your program.

```js
import keyway from 'keyway';

// 256-bit secret key
const secret = '...';
const { encrypt, decrypt } = await keyway(secret);

const payload = 'thingtoscramble';
const message = await encrypt(payload);

const decrypted = await decrypt(message);
console.log(decrypted);
// 'thingtoscramble'
```

## API

### await keyway(secret, options)

Creates and initializes an instance of the encryption system, constructing a keyring with a root key for each `secret`.

Returns an object with `encrypt` and `decrypt` functions.

#### secret

Type: `string` | [`ArrayBuffer`](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/ArrayBuffer) | [`DataView`](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/DataView) | [`TypedArray`](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/TypedArray) | `Iterable<string | ArrayBuffer | DataView | TypedArray>`<br>
Example: `crypto.getRandomValues(new Uint8Array(32))`

One or more secret keys in the form of random bytes or characters. The secret key is used to derive message keys that protect the payload data in `encrypt()` and ensure that only `decrypt()` can read the resulting messages.

The first key is considered the "active" key. It is the only one that is used for encrypting new messages. Any other keys, if provided, are only used for decryption. This enables key rotation, ensuring you can always update your key without losing access to old messages. Each message idehtifies the specific key that created it and Keyway will only ever attempt to decrypt a message with that specific key.

It is important that your key has high entropy. Keys must be at least 32 bytes. Strings are supported for convenience, mostly so that secrets can come from environment variables without conversion. However, you should not use a traditional password. You can easily generate a string with high entropy using various tools, such as `openssl`.

```sh
openssl rand -base64 32
```

If you must use a password, pass it through a function like [Argon2](https://en.wikipedia.org/wiki/Argon2) before handing it to Keyway.

#### initOptions

##### info

Type: `string`

An optional, but recommended identifier to enable domain separation for instances. This can be used to prevent messages from being decrypted by different instances, even if they share the same keys. By setting this to a different value across context boundaries within your application, you prevent swapping attacks across those boundaries. For example, a multi-tenant app might use a separate instance for each tenant and specify `info : tenantId` to isolate them, while still sharing a global secret.

#### await encrypt(payload, options)

Encrypts a payload to make it readable only by `decrypt()`, using a unique key derived from the `secret` given to `init()` and a randomly generated message salt.

Returns a `Uint8Array` message, consisting of a 16-byte salt, the encrypted payload (if any), and the 16-byte ChaCha20-Poly1305 authentication tag.

#### await decrypt(message, options)

Decrypts a message produced by `encrypt()` to retrieve the original payload, using a unique key derived from the `secret` given to `init()` and the message salt.

Returns a `Uint8Array` containing the decrypted message payload.

##### options

###### additionalData

Type: `string` | [`ArrayBuffer`](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/ArrayBuffer) | [`DataView`](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/DataView) | [`TypedArray`](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/TypedArray)<br>
Example: `'cookie=' + cookieName`

Domain separation for messages within and between instances. Similar to `initOptions.info`, but intended for data tied to the specific message being sent. Useful to prevent data encrypted by one instance from being decrypted by the same instance in the wrong context. For example, you could include a cookie name in the `additionalData` field to prevent an otherwise valid cookie from being maliciously renamed. You could also include the user ID to prevent swapping the same cookie across users.

If `additionalData` is supplied in both `init()` and `encrypt()`/`decrypt()`, then they will be combined.

## Contributing

See our [contributing guidelines](https://github.com/sholladay/keyway/blob/master/CONTRIBUTING.md "Guidelines for participating in this project") for more details.

1. [Fork it](https://github.com/sholladay/keyway/fork).
2. Make a feature branch: `git checkout -b my-new-feature`
3. Commit your changes: `git commit -am 'Add some feature'`
4. Push to the branch: `git push origin my-new-feature`
5. [Submit a pull request](https://github.com/sholladay/keyway/compare "Submit code to this project for review").

## License

[MPL-2.0](https://github.com/sholladay/keyway/blob/master/LICENSE "License for keyway") © [Seth Holladay](https://seth-holladay.com "Author of keyway")

Go make something, dang it.
