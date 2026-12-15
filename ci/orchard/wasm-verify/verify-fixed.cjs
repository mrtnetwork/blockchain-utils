'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const VERSION = 1;
const HISTORICAL = 0;
const DISABLE = 0;
const PROOF_BYTES = 4992;
const INSTANCE_BYTES = 320;
const FIELD_BYTES = 32;
const CIRCUIT_BYTES = 1716;
const SEED_BYTES = 32;
const MARKER = 'Verified pinned fixed Orchard proof and input guards through WASM';
const HISTORICAL_MARKER = 'Verified pinned historical Orchard proof and verify-only guard through WASM';

function readExactly(width) {
    const bytes = Buffer.alloc(width);
    let offset = 0;
    while (offset < width) {
        const count = fs.readSync(0, bytes, offset, width - offset, null);
        assert.notEqual(count, 0, 'incomplete Orchard WASM fixture');
        offset += count;
    }
    return bytes;
}

function throwsMessage(call, expected) {
    assert.throws(call, error => error === expected, `expected Orchard WASM error: ${expected}`);
}

function verifyFixture(wasm, historical) {
    const version = historical ? HISTORICAL : VERSION;
    const frame = historical ? 'OHV1' : 'OAV1';
    assert.ok(readExactly(4).equals(Buffer.from(frame)), 'bad Orchard WASM frame');
    const proof = readExactly(PROOF_BYTES);
    const instance = readExactly(INSTANCE_BYTES);
    const changedAnchor = readExactly(FIELD_BYTES);
    const packet = historical ? readExactly(CIRCUIT_BYTES) : null;
    assert.equal(fs.readSync(0, Buffer.alloc(1), 0, 1, null), 0, 'trailing Orchard WASM fixture bytes');
    assert.ok(!changedAnchor.equals(instance.subarray(0, FIELD_BYTES)), 'unchanged Orchard anchor');

    const handle = wasm.orchardPkNew(version);
    const verify = (proofBytes, instanceBytes, wireVersion = version, disable = DISABLE) =>
        wasm.orchardVerifyProof(handle, proofBytes, instanceBytes, wireVersion, disable);
    try {
        assert.ok(Number.isInteger(handle) && handle > 0, 'missing Orchard key handle');
        assert.equal(verify(proof, instance), true, 'pinned official Orchard proof');
        const changed = Buffer.from(instance);
        changedAnchor.copy(changed);
        assert.equal(verify(proof, changed), false, 'changed canonical Orchard anchor');

        changed.fill(0xff, 0, FIELD_BYTES);
        throwsMessage(() => verify(proof, changed), 'bad encoding');
        throwsMessage(() => verify(proof, instance, 3), 'bad encoding');
        throwsMessage(() => verify(proof, instance, 2), 'version mismatch');
        throwsMessage(() => verify(proof, instance, version, 1), 'bad flag');
        throwsMessage(() => verify(proof, instance, version, 2), 'bad flag');
        throwsMessage(() => verify(proof.subarray(0, 0), instance), 'empty proof');
        throwsMessage(() => verify(proof.subarray(0, PROOF_BYTES - 1), instance), 'bad length');
        throwsMessage(() => verify(proof, instance.subarray(0, INSTANCE_BYTES - 1)), 'bad instances length');
        throwsMessage(() => verify(proof, instance.subarray(0, 0)), 'bad instances length');
        if (historical) {
            const seed = Buffer.alloc(SEED_BYTES, 0x5d);
            const create = (input, limbs, wireVersion = version, flag = DISABLE, bytes = seed) =>
                wasm.orchardCreateProof(handle, input, limbs, wireVersion, flag, bytes);
            throwsMessage(() => create(packet.subarray(0, CIRCUIT_BYTES - 1), instance), 'bad inputs length');
            throwsMessage(() => create(packet, instance.subarray(0, INSTANCE_BYTES - 1)), 'bad instances length');
            throwsMessage(() => create(packet, instance, 1), 'version mismatch');
            throwsMessage(() => create(packet, instance, version, 1), 'bad flag');
            throwsMessage(() => create(packet, instance, version, DISABLE, seed.subarray(0, SEED_BYTES - 1)),
                'bad seed length');
            throwsMessage(() => create(packet, instance), 'prove');
        }
    } finally {
        wasm.orchardPkFree(handle);
    }
    throwsMessage(() => verify(proof, instance), 'bad proving-key handle');
    console.log(historical ? HISTORICAL_MARKER : MARKER);
}

function smoke(wasm, historical) {
    const version = historical ? HISTORICAL : VERSION;
    for (const name of ['orchardPkNew', 'orchardVerifyProof', 'orchardPkFree']) {
        assert.equal(typeof wasm[name], 'function', `missing generated Orchard export ${name}`);
    }
    if (historical) {
        assert.equal(typeof wasm.orchardCreateProof, 'function');
        throwsMessage(() => wasm.orchardCreateProof(0, Buffer.alloc(0), Buffer.alloc(0), version, DISABLE,
            Buffer.alloc(SEED_BYTES)), 'bad inputs length');
    } else {
        assert.equal(typeof wasm.orchardCreateProof, 'undefined');
    }
    throwsMessage(() => wasm.orchardPkNew(3), 'bad encoding');
    const instance = Buffer.alloc(INSTANCE_BYTES);
    throwsMessage(() => wasm.orchardVerifyProof(0, Buffer.alloc(0), instance, version, DISABLE), 'empty proof');
    throwsMessage(() => wasm.orchardVerifyProof(0, Buffer.alloc(PROOF_BYTES), instance, version, DISABLE),
        'bad proving-key handle');
    console.log(historical
        ? 'Verified generated historical Orchard WASM exports and guards'
        : 'Verified generated Orchard WASM verification exports and guards');
}

try {
    const [modulePath, mode, ...extra] = process.argv.slice(2);
    assert.ok(modulePath && extra.length === 0
        && [undefined, '--smoke', '--historical', '--smoke-historical'].includes(mode),
        'supply the generated Node module and at most one mode');
    const wasm = require(path.resolve(modulePath));
    if (mode === '--smoke' || mode === '--smoke-historical') {
        smoke(wasm, mode === '--smoke-historical');
    } else {
        verifyFixture(wasm, mode === '--historical');
    }
} catch (error) {
    console.error(String(error));
    process.exitCode = 1;
}
