'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const PROOF_BYTES = 192;
const FIELD_BYTES = 32;
const CHANGED_FIELD = 4 * FIELD_BYTES;
const FR_MODULUS_LE = Buffer.from(
    '01000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73', 'hex',
);
const SPEND = {
    name: 'Spend',
    kind: 0,
    parameterBytes: 47_958_396,
    fields: 7,
    set: 'saplingSetSpendParams',
};
const OUTPUT = {
    name: 'Output',
    kind: 1,
    parameterBytes: 3_592_860,
    fields: 5,
    set: 'saplingSetOutputParams',
};

function readExactly(length) {
    const data = Buffer.allocUnsafe(length);
    let offset = 0;
    while (offset < length) {
        const count = fs.readSync(0, data, offset, length - offset, null);
        assert.notEqual(count, 0, 'incomplete WASM verifier input');
        offset += count;
    }
    return data;
}

function throwsMessage(action, expected) {
    assert.throws(action, (error) => error === expected, `expected WASM error: ${expected}`);
}

function assertAbsent(wasm, handle, kind, proof, inputs) {
    assert.equal(wasm.saplingHasSpendParams(handle), false);
    assert.equal(wasm.saplingHasOutputParams(handle), false);
    throwsMessage(() => wasm.saplingVerify(handle, kind, proof, inputs), 'bad params handle');
}

function checkProof(wasm, handle, circuit, other, proof, inputs) {
    const verify = (kind, bytes, inputs) => wasm.saplingVerify(handle, kind, bytes, inputs);
    assert.equal(verify(circuit.kind, proof, inputs), true, 'proof verification');

    // Replace cm.u or anchor with a different canonical field value.
    const changed = Buffer.from(inputs);
    const original = inputs.subarray(CHANGED_FIELD, CHANGED_FIELD + FIELD_BYTES);
    changed.fill(0, CHANGED_FIELD, CHANGED_FIELD + FIELD_BYTES);
    if (original.every((byte) => byte === 0)) {
        changed[CHANGED_FIELD] = 1;
    }
    assert.equal(verify(circuit.kind, proof, changed), false, 'altered canonical statement');

    const malformedProof = Buffer.from(proof);
    malformedProof[0] &= 0x1f;
    assert.equal(verify(circuit.kind, malformedProof, inputs), false, 'malformed compressed proof');

    const malformedInputs = Buffer.from(inputs);
    FR_MODULUS_LE.copy(malformedInputs, CHANGED_FIELD);
    throwsMessage(() => verify(circuit.kind, proof, malformedInputs), 'bad inputs');

    const otherWidth = Buffer.alloc(other.fields * FIELD_BYTES);
    throwsMessage(() => verify(other.kind, proof, otherWidth), 'kind/length mismatch');
    throwsMessage(() => verify(2, proof, inputs), 'bad kind');
    throwsMessage(() => verify(circuit.kind, proof, otherWidth), 'kind/length mismatch');
    throwsMessage(() => verify(circuit.kind, proof.subarray(1), inputs), 'bad proof length');
    throwsMessage(() => verify(circuit.kind, Buffer.concat([proof, Buffer.alloc(1)]), inputs),
        'bad proof length');
    throwsMessage(() => verify(circuit.kind, proof, inputs.subarray(1)), 'kind/length mismatch');
    throwsMessage(() => verify(circuit.kind, proof, Buffer.concat([inputs, Buffer.alloc(1)])),
        'kind/length mismatch');
}

function checkPublishedSetter(wasm, circuit) {
    assert.equal(typeof wasm.saplingSetPublishedParams, 'function');
    const truncated = Uint8Array.of(0);
    throwsMessage(() => wasm.saplingSetPublishedParams(256, truncated), 'bad kind');
    throwsMessage(() => wasm.saplingSetPublishedParams(circuit.kind, truncated), 'bad params');
}

function checkPublishedLeanSetter(wasm, circuit) {
    assert.equal(typeof wasm.SaplingVerifyingKey, 'function');
    assert.equal(typeof wasm.SaplingVerifyingKey.prototype.free, 'function');
    assert.equal(typeof wasm.saplingSetPublishedVerifyingKey, 'function');
    assert.equal(typeof wasm.saplingVerifyWithKey, 'function');
    const truncated = Uint8Array.of(0);
    throwsMessage(() => wasm.saplingSetPublishedVerifyingKey(256, truncated), 'bad kind');
    throwsMessage(() => wasm.saplingSetPublishedVerifyingKey(circuit.kind, truncated), 'bad params');
}

function verifyLeanCeremony(wasm, circuit, other, params, official, product, inputs) {
    checkPublishedLeanSetter(wasm, circuit);
    throwsMessage(() => wasm.saplingSetPublishedVerifyingKey(other.kind, params), 'bad params');
    // Preserve the exact file length and VK prefix while testing the digest over the suffix.
    params[params.length - 1] ^= 1;
    try {
        throwsMessage(() => wasm.saplingSetPublishedVerifyingKey(circuit.kind, params), 'bad params');
    } finally {
        params[params.length - 1] ^= 1;
    }
    const key = wasm.saplingSetPublishedVerifyingKey(circuit.kind, params);
    const verify = (proof, publicInputs) => wasm.saplingVerifyWithKey(key, proof, publicInputs);
    try {
        assert.ok(key instanceof wasm.SaplingVerifyingKey);
        assert.throws(() => wasm.saplingVerifyWithKey(0, official, inputs));
        const changed = Buffer.from(inputs);
        const original = inputs.subarray(CHANGED_FIELD, CHANGED_FIELD + FIELD_BYTES);
        changed.fill(0, CHANGED_FIELD, CHANGED_FIELD + FIELD_BYTES);
        if (original.every((byte) => byte === 0)) {
            changed[CHANGED_FIELD] = 1;
        }
        const noncanonical = Buffer.from(inputs);
        FR_MODULUS_LE.copy(noncanonical, CHANGED_FIELD);
        for (const proof of [official, product]) {
            assert.equal(verify(proof, inputs), true);
            assert.equal(verify(proof, changed), false);
            throwsMessage(() => verify(proof, noncanonical), 'bad inputs');
        }
        const malformedProof = Buffer.from(official);
        malformedProof[0] &= 0x1f;
        assert.equal(verify(malformedProof, inputs), false);
        throwsMessage(() => verify(official.subarray(1), inputs), 'bad proof length');
        throwsMessage(() => verify(official, Buffer.alloc(other.fields * FIELD_BYTES)),
            'bad inputs length');
    } finally {
        key.free();
    }
    assert.throws(() => verify(official, inputs));
    console.log(
        `Verified Sapling ${circuit.name} published verifying key, both proofs and owner lifecycle through generated WASM`,
    );
}

function verifyCeremony(wasm, mode) {
    const header = readExactly(5);
    assert.ok(header.subarray(0, 4).equals(Buffer.from('SAV1')), 'bad verifier frame version');
    assert.ok(header[4] === SPEND.kind || header[4] === OUTPUT.kind, 'unknown circuit kind');
    const [circuit, other] = header[4] === SPEND.kind ? [SPEND, OUTPUT] : [OUTPUT, SPEND];

    let params = readExactly(circuit.parameterBytes);
    const publicWire = readExactly(2 * PROOF_BYTES + circuit.fields * FIELD_BYTES);
    assert.equal(fs.readSync(0, Buffer.alloc(1), 0, 1, null), 0, 'trailing verifier input');
    const official = publicWire.subarray(0, PROOF_BYTES);
    const product = publicWire.subarray(PROOF_BYTES, 2 * PROOF_BYTES);
    const inputs = publicWire.subarray(2 * PROOF_BYTES);
    assert.ok(!official.equals(product), 'ceremony requires distinct proof producers');
    if (mode === '--published-lean') {
        verifyLeanCeremony(wasm, circuit, other, params, official, product, inputs);
        return;
    }
    assertAbsent(wasm, 0, circuit.kind, official, inputs);

    const published = mode === '--published';
    if (published) {
        checkPublishedSetter(wasm, circuit);
    }
    const handle = published
        ? wasm.saplingSetPublishedParams(circuit.kind, params)
        : wasm[circuit.set](params);
    params = undefined;
    try {
        assert.ok(Number.isInteger(handle) && handle > 0, 'missing parameter handle');
        assert.equal(wasm.saplingHasSpendParams(handle), circuit.kind === SPEND.kind);
        assert.equal(wasm.saplingHasOutputParams(handle), circuit.kind === OUTPUT.kind);
        for (const [producer, proof] of [['official', official], ['product', product]]) {
            try {
                checkProof(wasm, handle, circuit, other, proof, inputs);
            } catch (error) {
                throw new Error(`${circuit.name} ${producer} proof: ${String(error)}`);
            }
        }
    } finally {
        wasm.saplingParamsFree(handle);
    }
    assertAbsent(wasm, handle, circuit.kind, official, inputs);
    const description = published ? 'published parameters and both proofs' : 'ceremony proof bytes';
    console.log(`Verified Sapling ${circuit.name} ${description} through WASM`);
}

function smoke(wasm, published) {
    wasm.saplingParamsFree(0);
    for (const circuit of [SPEND, OUTPUT]) {
        throwsMessage(() => wasm[circuit.set](new Uint8Array()), 'bad params');
        if (published) {
            checkPublishedSetter(wasm, circuit);
        }
        const inputs = Buffer.alloc(circuit.fields * FIELD_BYTES);
        assertAbsent(wasm, 0, circuit.kind, Buffer.alloc(PROOF_BYTES), inputs);
        for (const length of [PROOF_BYTES - 1, PROOF_BYTES + 1]) {
            throwsMessage(() => wasm.saplingVerify(0, circuit.kind, Buffer.alloc(length), inputs),
                'bad proof length');
        }
    }
    const suffix = published ? ' and published-setter guards' : '';
    console.log(`Verified Sapling WASM generated exports and empty-fixture guards${suffix}`);
}

try {
    const [modulePath, mode, ...extra] = process.argv.slice(2);
    assert.ok(modulePath && extra.length === 0
        && [undefined, '--smoke', '--published', '--smoke-published', '--published-lean',
            '--smoke-published-lean'].includes(mode),
        'supply the generated Node module and an optional Sapling verification mode');
    const wasm = require(path.resolve(modulePath));
    if (mode === '--smoke' || mode === '--smoke-published') {
        smoke(wasm, mode === '--smoke-published');
    } else if (mode === '--smoke-published-lean') {
        for (const circuit of [SPEND, OUTPUT]) {
            checkPublishedLeanSetter(wasm, circuit);
        }
        console.log('Verified Sapling WASM generated verification-only exports and loader guards');
    } else {
        verifyCeremony(wasm, mode);
    }
} catch (error) {
    console.error(String(error));
    process.exitCode = 1;
}
