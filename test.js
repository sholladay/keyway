import test from 'ava';
import keyway from './index.js';

const testSecret = 'super safe passphrase abcdefghijklmnopqrstuvwxyz';

test('keyway()', async (t) => {
    const { encrypt, decrypt } = await keyway(testSecret);

    const message = await encrypt('bigfootisreal');
    const payload = await decrypt(message);
    t.is(new TextDecoder().decode(payload), 'bigfootisreal');
});

test('round trip with info', async (t) => {
    const { encrypt, decrypt } = await keyway(testSecret, { info : 'my-feature' });

    const message = await encrypt('bigfootisreal');
    const payload = await decrypt(message);
    t.is(new TextDecoder().decode(payload), 'bigfootisreal');
});

test('round trip with additionalData', async (t) => {
    const { encrypt, decrypt } = await keyway(testSecret, { additionalData : 'role=admin' });

    const message = await encrypt('bigfootisreal');
    const payload = await decrypt(message);
    t.is(new TextDecoder().decode(payload), 'bigfootisreal');
});

test('round trip with additionalData via encrypt() and decrypt()', async (t) => {
    const { encrypt, decrypt } = await keyway(testSecret);

    const additionalData = 'role=admin';
    const message = await encrypt('bigfootisreal', { additionalData });
    const payload = await decrypt(message, { additionalData });
    t.is(new TextDecoder().decode(payload), 'bigfootisreal');
});

test('decrypt() fails if info does not match', async (t) => {
    const alice = await keyway(testSecret, { info : 'my-feature' });
    const bob = await keyway(testSecret, { info : 'my-feature-2' });

    const message = await alice.encrypt('bigfootisreal');
    const error = await t.throwsAsync(bob.decrypt(message));
    t.is(error.name, 'Error');
    t.is(error.message, 'Unable to decrypt message, no matching key is available');
});

test('decrypt() fails if additionalData does not match instance', async (t) => {
    const { encrypt, decrypt } = await keyway(testSecret, { additionalData : 'role=admin' });

    const message = await encrypt('bigfootisreal');
    const error = await t.throwsAsync(decrypt(message, { additionalData : 'role=wizard' }));
    t.is(error.name, 'OperationError');
    t.is(error.message, 'The operation failed for an operation-specific reason');
});

test('decrypt() fails if additionalData does not match encrypt()', async (t) => {
    const { encrypt, decrypt } = await keyway(testSecret);

    const message = await encrypt('bigfootisreal', { additionalData : 'role=admin' });
    const error = await t.throwsAsync(decrypt(message, { additionalData : 'role=wizard' }));
    t.is(error.name, 'OperationError');
    t.is(error.message, 'The operation failed for an operation-specific reason');
});

test('encrypt() produces unique output every time', async (t) => {
    t.plan(401);
    const { encrypt } = await keyway(testSecret);

    const blanks = await Promise.all(Array.from({ length : 100 }, async () => {
        const blank = await encrypt('');
        return blank.join('');
    }));

    const foos = await Promise.all(Array.from({ length : 100 }, async () => {
        const foo = await encrypt('foos');
        return foo.join('');
    }));

    const longs = await Promise.all(Array.from({ length : 100 }, async () => {
        const long = await encrypt('a bit longer than before');
        return long.join('');
    }));

    const rockets = await Promise.all(Array.from({ length : 100 }, async () => {
        const long = await encrypt('🚀');
        return long.join('');
    }));

    const outputs = new Set([...blanks, ...foos, ...longs, ...rockets]);

    t.is(outputs.size, 400, 'there must be no duplicates');

    for (const output of outputs) {
        t.true(output.startsWith('8220725220216711275115'), 'all must have the same key ID in the header');
    }
});

test('encrypt() uses the first key', async (t) => {
    const newest = testSecret + 'new';
    const middle = testSecret + 'middle';
    const oldest = testSecret + 'old';

    const alice = await keyway([newest, middle, oldest]);
    const bob = await keyway(newest);

    const message = await alice.encrypt('Hello, world!');
    const payload = await bob.decrypt(message);

    t.is(new TextDecoder().decode(payload), 'Hello, world!');
});

test('decrypt() uses inactive keys', async (t) => {
    const newest = testSecret + 'new';
    const middle = testSecret + 'middle';
    const oldest = testSecret + 'old';

    const alice = await keyway(middle);
    const bob = await keyway([newest, middle, oldest]);

    const message = await alice.encrypt('Hello, world!');
    const payload = await bob.decrypt(message);

    t.is(new TextDecoder().decode(payload), 'Hello, world!');
});

test('decrypt() fails if message has been modified', async (t) => {
    const { encrypt, decrypt } = await keyway(testSecret);

    const message = await encrypt('Hello, world!');

    for (const [i, byte] of message.entries()) {
        // Note: 256 wraps around to 0 automatically
        const byteOverflow = message.with(i, byte + 1);
        // eslint-disable-next-line no-bitwise
        const bitFlipped = message.with(i, byte ^ 0xFF);

        const overflowError = await t.throwsAsync(decrypt(byteOverflow));
        const errorName = (i < 8) ? 'Error' : 'OperationError';
        const errorMessage = (i < 8)
            ? 'Unable to decrypt message, no matching key is available'
            : 'The operation failed for an operation-specific reason';
        t.is(overflowError.name, errorName);
        t.is(overflowError.message, errorMessage);

        const flippedError = await t.throwsAsync(decrypt(bitFlipped));
        t.is(flippedError.name, errorName);
        t.is(flippedError.message, errorMessage);
    }
});
