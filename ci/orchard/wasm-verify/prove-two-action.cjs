'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const VERSION = 2;
const DISABLE_CROSS_ADDRESS = 1;
const FIELD_BYTES = 32;
const WITNESS_BYTES = 1716;
const STATEMENT_BYTES = 320;
const PROOF_BYTES = 7264;
const SEED_BYTES = 32;
const SECOND_COMMITMENT = STATEMENT_BYTES + 6 * FIELD_BYTES;

function readInto(bytes) {
    let offset = 0;
    while (offset < bytes.length) {
        const count = fs.readSync(0, bytes, offset, bytes.length - offset, null);
        assert.ok(count > 0, 'incomplete Orchard batch frame');
        offset += count;
    }
    return bytes;
}

function expectError(operation, message) {
    assert.throws(operation, error => error === message);
}

function prove(wasm) {
    const witness = Buffer.alloc(2 * WITNESS_BYTES);
    const seed = Buffer.alloc(SEED_BYTES);
    let handle;
    let proof;
    let original;
    try {
        assert.ok(readInto(Buffer.alloc(4)).equals(Buffer.from('OAP1')), 'bad Orchard batch frame');
        readInto(witness);
        original = readInto(Buffer.alloc(2 * STATEMENT_BYTES));
        const changedCommitment = readInto(Buffer.alloc(FIELD_BYTES));
        const official = readInto(Buffer.alloc(PROOF_BYTES));
        readInto(seed);
        assert.equal(fs.readSync(0, Buffer.alloc(1), 0, 1, null), 0, 'trailing Orchard batch frame');

        const changed = Buffer.from(original);
        changedCommitment.copy(changed, SECOND_COMMITMENT);
        assert.ok(!changed.equals(original), 'unchanged second Orchard commitment');
        const swapped = Buffer.concat([
            original.subarray(STATEMENT_BYTES),
            original.subarray(0, STATEMENT_BYTES),
        ]);
        assert.ok(!swapped.equals(original), 'unchanged Orchard action order');
        handle = wasm.orchardPkNew(VERSION);
        assert.ok(Number.isInteger(handle) && handle > 0, 'missing Orchard key handle');
        const create = (input, limbs, blind = seed, flag = DISABLE_CROSS_ADDRESS) =>
            wasm.orchardCreateProof(handle, input, limbs, VERSION, flag, blind);
        expectError(() => create(witness.subarray(0, witness.length - 1), original),
            'bad inputs length');
        expectError(() => create(witness, original.subarray(0, original.length - 1)),
            'bad instances length');
        expectError(() => create(witness, original.subarray(0, STATEMENT_BYTES)),
            'bad instances length');
        expectError(() => create(witness, original, seed.subarray(0, SEED_BYTES - 1)),
            'bad seed length');
        expectError(() => create(witness, original, seed, 0), 'bad encoding');
        proof = create(witness, original);
        assert.ok(proof instanceof Uint8Array && proof.length === PROOF_BYTES,
            'wrong Orchard WASM proof width');

        const verify = (bytes, statement) =>
            wasm.orchardVerifyProof(handle, bytes, statement, VERSION, DISABLE_CROSS_ADDRESS);
        for (const bytes of [official, proof]) {
            assert.equal(verify(bytes, original), true, 'generated verifier rejected batch proof');
            assert.equal(verify(bytes, changed), false, 'generated verifier accepted changed commitment');
            assert.equal(verify(bytes, swapped), false, 'generated verifier accepted swapped Actions');
        }
    } finally {
        witness.fill(0);
        seed.fill(0);
        if (handle !== undefined) wasm.orchardPkFree(handle);
    }
    expectError(() => wasm.orchardVerifyProof(handle, proof, original, VERSION, DISABLE_CROSS_ADDRESS),
        'bad proving-key handle');
    process.stdout.write(Buffer.from(proof.buffer, proof.byteOffset, proof.byteLength));
}

function smoke(wasm) {
    for (const name of ['orchardPkNew', 'orchardPkFree', 'orchardCreateProof', 'orchardVerifyProof']) {
        assert.equal(typeof wasm[name], 'function');
    }
    expectError(() => wasm.orchardCreateProof(0, new Uint8Array(), new Uint8Array(),
        VERSION, DISABLE_CROSS_ADDRESS, new Uint8Array(SEED_BYTES)), 'bad inputs length');
    const statements = Buffer.alloc(2 * STATEMENT_BYTES);
    statements[9 * FIELD_BYTES] = 1;
    statements[STATEMENT_BYTES + 9 * FIELD_BYTES] = 1;
    expectError(() => wasm.orchardVerifyProof(0, Buffer.alloc(PROOF_BYTES), statements,
        VERSION, DISABLE_CROSS_ADDRESS), 'bad proving-key handle');
    console.log('Verified generated Orchard two-Action proving and verification exports');
}

try {
    const [modulePath, mode, ...extra] = process.argv.slice(2);
    assert.ok(modulePath && extra.length === 0 && (mode === undefined || mode === '--smoke'));
    const wasm = require(path.resolve(modulePath));
    if (mode === '--smoke') {
        smoke(wasm);
    } else {
        prove(wasm);
    }
} catch {
    process.stderr.write('Orchard WASM two-Action check failed\n');
    process.exitCode = 1;
}
