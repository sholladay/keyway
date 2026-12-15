import { minSecretSize } from './constants.js';

const encoder = new TextEncoder();

const isArrayBuffer = (value) => {
    return value instanceof ArrayBuffer
        || Object.prototype.toString.call(value) === '[object ArrayBuffer]';
};

export const isBufferSource = (value) => {
    return isArrayBuffer(value) || ArrayBuffer.isView(value);
};

export const isIterable = (input) => {
    return Boolean(input) && typeof input[Symbol.iterator] === 'function';
};

/**
 * Normalizes any string or WebCrypto BufferSource (ArrayBuffer or ArrayBufferView)
 * into a zero-copy Uint8Array over its exact byte slice.
 * @param {string | BufferSource} input The value to normalize into a buffer
 * @param {string} label A label for error messages to use to identify the `input`
 */
export const normalizeBuffer = (input, label = 'input') => {
    if (ArrayBuffer.isView(input)) {
        if (!isArrayBuffer(input.buffer)) {
            throw new TypeError(`${label} must not be backed by a SharedArrayBuffer`);
        }
        return input instanceof Uint8Array
            ? input
            : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }

    if (isArrayBuffer(input)) {
        return new Uint8Array(input);
    }

    if (typeof input === 'string') {
        return encoder.encode(input);
    }

    throw new TypeError(`${label} must be an ArrayBuffer, ArrayBufferView, or string`);
};

/**
 * Derive a 256 bit (32 byte) key from a password
 * @param {string | BufferSource} password Input with potentially low entropy
 * @param {string | BufferSource} salt Unique salt for the password
 * @returns {Promise<ArrayBuffer>} Bytes with sufficient entropy to be used as a key for `keyway()`
 */
export const fromPassword = async (password, salt) => {
    password = normalizeBuffer(password, 'password');
    salt = normalizeBuffer(salt, 'salt');

    if (password.byteLength < 32) {
        throw new RangeError('password must be at least 32 bytes');
    }
    if (salt.byteLength < 16) {
        throw new RangeError('salt must be at least 16 bytes');
    }

    const baseKey = await crypto.subtle.importKey(
        'raw-secret',
        password,
        'Argon2id',
        false,
        ['deriveBits']
    );

    // 2. Derive 256 bits (32 bytes) using Argon2id
    const key = await crypto.subtle.deriveBits(
        {
            name        : 'Argon2id',
            nonce       : salt,
            memory      : 65_536,
            passes      : 3,
            parallelism : 4
        },
        baseKey,
        minSecretSize * 8
    );

    return key;
};
