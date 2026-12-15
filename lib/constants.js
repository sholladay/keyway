export const protocol = 'keyway@1';
export const keyIdSize = 8;
export const saltSize = 16;
export const authTagSize = 16;
export const headerSize = keyIdSize + saltSize;
// Size of the message when payload is empty
export const minMessageSize = headerSize + authTagSize;
export const minSecretSize = 32;
// A static nonce to satisfy ChaCha20-Poly1305 (we use per-message keys instead of a random nonce)
export const zeroNonce = new Uint8Array(12);
