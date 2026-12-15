import {
    headerSize,
    keyIdSize,
    minMessageSize,
    minSecretSize,
    protocol,
    saltSize,
    zeroNonce
} from './lib/constants.js';
import {
    isBufferSource,
    isIterable,
    normalizeBuffer
} from './lib/utils.js';

const encoder = new TextEncoder();

/**
 * Decodes an 8-byte Uint8Array slice into an unsigned 64-bit BigInt for O(1) Map lookups.
 * @param {Uint8Array} bytes The encoded ID of a key
 */
const decodeKeyId = (bytes) => {
    const view = new DataView(bytes.buffer, bytes.byteOffset, keyIdSize);
    return view.getBigUint64(0);
};

/**
 * Encodes a 64-bit BigInt to a Uint8Array so it can be passed to WebCrypto.
 * @param {bigint} id The decoded ID of a key
 */
const encodeKeyId = (id) => {
    const bytes = new Uint8Array(keyIdSize);
    const view = new DataView(bytes.buffer);
    view.setBigUint64(0, id);
    return bytes;
};

// Derive a deterministic, non-secret 8-byte Key ID from the secret using HKDF
const deriveKeyId = async (key, { info }) => {
    const bits = await crypto.subtle.deriveBits(
        {
            name : 'HKDF',
            hash : 'SHA3-256',
            info : encoder.encode(`${info}:key-id`),
            salt : new Uint8Array()
        },
        key,
        keyIdSize * 8
    );
    return new Uint8Array(bits);
};

const normalizeSecret = (secret, label = 'secret') => {
    let bytes;
    let format;

    if (typeof secret === 'string') {
        try {
            bytes = Uint8Array.fromHex(secret);
            format = 'hex';
        }
        catch {
            try {
                bytes = Uint8Array.fromBase64(secret);
                format = 'base64';
            }
            catch {
                try {
                    bytes = Uint8Array.fromBase64(secret, { alphabet : 'base64url' });
                    format = 'base64url';
                }
                catch {
                    // Thanks
                }
            }
        }
    }

    bytes ||= normalizeBuffer(secret, label);

    if (bytes.byteLength < minSecretSize) {
        format = format ? ` (${format})` : '';
        throw new Error(`Invalid ${label}, expected at least ${minSecretSize} bytes, got ${bytes.byteLength} bytes${format}`);
    }

    return bytes;
};

/**
 * Combines header bytes + optional instance/call AAD segments with 4-byte
 * big-endian length prefixes so boundaries cannot collide.
 * @param {Array} segments Items to insert into the buffer
 */
const buildAdditionalData = (...segments) => {
    const valid = segments
        .filter((segment) => {
            return segment !== undefined;
        })
        .map((segment) => {
            return normalizeBuffer(segment, 'additionalData');
        });

    let totalLength = 0;
    for (const segment of valid) {
        totalLength += 4 + segment.byteLength;
    }

    const combined = new Uint8Array(totalLength);
    const view = new DataView(combined.buffer);
    let offset = 0;

    for (const segment of valid) {
        view.setUint32(offset, segment.byteLength, false);
        offset += 4;
        combined.set(segment, offset);
        offset += segment.byteLength;
    }

    return combined;
};

const deriveMessageKey = async (info, rootKey, salt, usage) => {
    const messageKey = await crypto.subtle.deriveKey(
        {
            name : 'HKDF',
            hash : 'SHA3-256',
            info : encoder.encode(`${info}:message-key`),
            salt
        },
        rootKey,
        { name : 'ChaCha20-Poly1305' },
        false,
        [usage]
    );

    return messageKey;
};

const encrypt = async (payload, { key : rootKey, keyId }, options) => {
    const salt = crypto.getRandomValues(new Uint8Array(saltSize));
    const messageKey = await deriveMessageKey(options.info, rootKey, salt, 'encrypt');

    const algorithm = {
        name           : 'ChaCha20-Poly1305',
        iv             : zeroNonce,
        additionalData : buildAdditionalData(keyId, salt, options.additionalData)
    };

    const cipherAndTag = await crypto.subtle.encrypt(algorithm, messageKey, normalizeBuffer(payload, 'payload'));
    const message = new Uint8Array(headerSize + cipherAndTag.byteLength);

    message.set(keyId, 0);
    message.set(salt, keyIdSize);
    message.set(new Uint8Array(cipherAndTag), headerSize);

    return message;
};

const decrypt = async (message, rootKeys, options) => {
    const bytes = normalizeBuffer(message, 'message');

    if (bytes.byteLength < minMessageSize) {
        throw new Error(`Invalid message, expected at least ${minMessageSize} bytes, got ${bytes.byteLength}`);
    }

    const keyId = bytes.subarray(0, keyIdSize);
    const rootKey = rootKeys.get(decodeKeyId(keyId));
    if (!rootKey) {
        throw new Error('Unable to decrypt message, no matching key is available');
    }
    const salt = bytes.subarray(keyIdSize, headerSize);
    const cipherAndTag = bytes.subarray(headerSize);

    const messageKey = await deriveMessageKey(options.info, rootKey, salt, 'decrypt');

    const algorithm = {
        name           : 'ChaCha20-Poly1305',
        iv             : zeroNonce,
        additionalData : buildAdditionalData(keyId, salt, options.additionalData)
    };

    const payload = await crypto.subtle.decrypt(algorithm, messageKey, cipherAndTag);
    return new Uint8Array(payload);
};

const keyway = async (secrets, options) => {
    if (!secrets) {
        throw new Error('A `secret` must be provided for encryption');
    }
    if (typeof secrets === 'string' || isBufferSource(secrets)) {
        secrets = [secrets];
    }
    if (!isIterable(secrets)) {
        throw new TypeError('Invalid `secret`, expected a string, BufferSource, array, or other iterable');
    }
    secrets = new Set(Array.from(secrets, (secret, index) => {
        return normalizeSecret(secret, `\`secret\` at index ${index}`);
    }));

    if (secrets.size === 0) {
        throw new Error('At least one `secret` must be provided for encryption');
    }

    const info = (options?.info ?? '').trim();
    options = {
        ...options,
        additionalData : buildAdditionalData(protocol, options?.additionalData),
        info           : protocol + (info ? `:${info}` : '')
    };

    const rootKeys = new Map();

    for (const secret of secrets) {
        const rootKey = await crypto.subtle.importKey(
            'raw',
            secret,
            { name : 'HKDF' },
            false,
            ['deriveBits', 'deriveKey']
        );
        const keyId = await deriveKeyId(rootKey, options);
        const decoded = decodeKeyId(keyId);
        if (rootKeys.has(decoded)) {
            throw new Error('A hash collision has occurred while creating IDs for `secrets`, the most recent secret likely needs to be replaced');
        }
        rootKeys.set(decoded, rootKey);
    }

    const [id, activeKey] = rootKeys.entries().next().value;
    const activeKeyId = encodeKeyId(id);

    return {
        async encrypt(payload, { additionalData } = {}) {
            additionalData = buildAdditionalData(options.additionalData, additionalData);
            const message = await encrypt(payload,
                {
                    key   : activeKey,
                    keyId : activeKeyId
                },
                {
                    ...options,
                    additionalData
                });

            return message;
        },
        async decrypt(message, { additionalData } = {}) {
            additionalData = buildAdditionalData(options.additionalData, additionalData);
            const payload = await decrypt(message, rootKeys, {
                ...options,
                additionalData
            });
            return payload;
        }
    };
};

export default keyway;
export { fromPassword } from './lib/utils.js';
