'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const FRAME = Buffer.from([0x53, 0x41, 0x50, 0x4f, 1]);
const OUTPUT_KIND = 1;
const PARAMETER_BYTES = 3_592_860;
const WITNESS_BYTES = 168;
const PROOF_BYTES = 192;
const RESULT_BYTES = 4 + PROOF_BYTES + 160;

function readInto(destination) {
    let offset = 0;
    while (offset < destination.length) {
        const count = fs.readSync(0, destination, offset, destination.length - offset, null);
        assert.notEqual(count, 0, 'incomplete WASM Output proving input');
        offset += count;
    }
    return destination;
}

function prove(wasm) {
    assert.ok(readInto(Buffer.alloc(FRAME.length)).equals(FRAME), 'bad WASM Output frame');
    let parameters = readInto(Buffer.allocUnsafe(PARAMETER_BYTES));
    const seed = Buffer.alloc(32);
    const witness = Buffer.alloc(WITNESS_BYTES);
    let handle;
    let result;
    try {
        readInto(seed);
        readInto(witness);
        assert.equal(fs.readSync(0, Buffer.alloc(1), 0, 1, null), 0, 'trailing WASM Output input');
        handle = wasm.saplingSetPublishedParams(OUTPUT_KIND, parameters);
        parameters = undefined;
        assert.ok(Number.isInteger(handle) && handle > 0, 'missing Output parameter handle');
        assert.equal(wasm.saplingHasOutputParams(handle), true);
        assert.equal(wasm.saplingHasSpendParams(handle), false);
        assert.equal(wasm.rngIsSeeded(), false, 'proving requires a fresh fixture RNG');
        assert.equal(wasm.rngSeed(seed), true, 'could not seed the fixture RNG');
        seed.fill(0);
        assert.equal(wasm.rngIsSeeded(), true);
        result = wasm.saplingProve(handle, OUTPUT_KIND, witness);
    } finally {
        seed.fill(0);
        witness.fill(0);
        if (handle !== undefined) wasm.saplingParamsFree(handle);
    }
    assert.equal(wasm.saplingHasOutputParams(handle), false);
    assert.equal(wasm.saplingHasSpendParams(handle), false);
    assert.ok(result instanceof Uint8Array && result.length === RESULT_BYTES, 'bad Output result width');
    const packet = Buffer.from(result.buffer, result.byteOffset, result.byteLength);
    assert.equal(packet.readUInt32LE(0), PROOF_BYTES, 'bad Output proof width');
    process.stdout.write(packet);
}

function smoke(wasm) {
    for (const name of ['saplingSetPublishedParams', 'saplingProve', 'saplingParamsFree',
        'saplingHasSpendParams', 'saplingHasOutputParams', 'rngSeed', 'rngIsSeeded']) {
        assert.equal(typeof wasm[name], 'function', `missing generated WASM export ${name}`);
    }
    assert.equal(wasm.rngIsSeeded(), false);
    assert.equal(wasm.rngSeed(new Uint8Array()), false);
    assert.throws(() => wasm.saplingSetPublishedParams(OUTPUT_KIND, new Uint8Array()),
        (error) => error === 'bad params');
    assert.throws(() => wasm.saplingProve(0, OUTPUT_KIND, new Uint8Array()),
        (error) => error === 'bad params handle');
    assert.equal(wasm.rngIsSeeded(), false);
    console.log('Verified Sapling Output WASM generated prove and RNG exports');
}

try {
    const [modulePath, mode, ...extra] = process.argv.slice(2);
    assert.ok(modulePath && extra.length === 0 && (mode === undefined || mode === '--smoke'),
        'supply the generated Node module and optionally --smoke');
    const wasm = require(path.resolve(modulePath));
    if (mode === '--smoke') {
        smoke(wasm);
    } else {
        prove(wasm);
    }
} catch (error) {
    console.error(String(error));
    process.exitCode = 1;
}
