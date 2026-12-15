'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const VERSION = 1;
const DISABLE = 0;
const PROOF_BYTES = 4992;
const INSTANCE_BYTES = 320;
const FIELD_BYTES = 32;
const MARKER = 'Verified pinned fixed Orchard proof and input guards through WASM';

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

function verifyFixed(wasm) {
    assert.ok(readExactly(4).equals(Buffer.from('OAV1')), 'bad Orchard WASM frame');
    const proof = readExactly(PROOF_BYTES);
    const instance = readExactly(INSTANCE_BYTES);
    const changedAnchor = readExactly(FIELD_BYTES);
    assert.equal(fs.readSync(0, Buffer.alloc(1), 0, 1, null), 0, 'trailing Orchard WASM fixture bytes');
    assert.ok(!changedAnchor.equals(instance.subarray(0, FIELD_BYTES)), 'unchanged Orchard anchor');

    const handle = wasm.orchardPkNew(VERSION);
    const verify = (proofBytes, instanceBytes, version = VERSION, disable = DISABLE) =>
        wasm.orchardVerifyProof(handle, proofBytes, instanceBytes, version, disable);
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
        throwsMessage(() => verify(proof, instance, VERSION, 1), 'bad flag');
        throwsMessage(() => verify(proof, instance, VERSION, 2), 'bad flag');
        throwsMessage(() => verify(proof.subarray(0, 0), instance), 'empty proof');
        throwsMessage(() => verify(proof.subarray(0, PROOF_BYTES - 1), instance), 'bad length');
        throwsMessage(() => verify(proof, instance.subarray(0, INSTANCE_BYTES - 1)), 'bad instances length');
        throwsMessage(() => verify(proof, instance.subarray(0, 0)), 'bad instances length');
    } finally {
        wasm.orchardPkFree(handle);
    }
    throwsMessage(() => verify(proof, instance), 'bad proving-key handle');
    console.log(MARKER);
}

function smoke(wasm) {
    for (const name of ['orchardPkNew', 'orchardVerifyProof', 'orchardPkFree']) {
        assert.equal(typeof wasm[name], 'function', `missing generated Orchard export ${name}`);
    }
    assert.equal(typeof wasm.orchardCreateProof, 'undefined');
    throwsMessage(() => wasm.orchardPkNew(3), 'bad encoding');
    const instance = Buffer.alloc(INSTANCE_BYTES);
    throwsMessage(() => wasm.orchardVerifyProof(0, Buffer.alloc(0), instance, VERSION, DISABLE), 'empty proof');
    throwsMessage(() => wasm.orchardVerifyProof(0, Buffer.alloc(PROOF_BYTES), instance, VERSION, DISABLE),
        'bad proving-key handle');
    console.log('Verified generated Orchard WASM verification exports and guards');
}

try {
    const [modulePath, mode, ...extra] = process.argv.slice(2);
    assert.ok(modulePath && extra.length === 0 && (mode === undefined || mode === '--smoke'),
        'supply the generated Node module and optionally --smoke');
    const wasm = require(path.resolve(modulePath));
    if (mode === '--smoke') {
        smoke(wasm);
    } else {
        verifyFixed(wasm);
    }
} catch (error) {
    console.error(String(error));
    process.exitCode = 1;
}
