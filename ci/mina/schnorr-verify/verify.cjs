'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join, resolve } = require('node:path');

const { minaSchnorrVerify } = require(resolve(process.argv[2]));
const fixture = readFileSync(join(__dirname, 'fixtures/o1js-testnet-fields.bin'));
assert.equal(fixture.length, 192);
const key = fixture.subarray(0, 32);
const fields = fixture.subarray(32, 128);
const signature = fixture.subarray(128);
const packed = new Uint8Array(0);
const changedFields = Uint8Array.from(fields);
assert.equal(changedFields[64], 3);
changedFields[64] = 4;

assert.equal(minaSchnorrVerify(key, fields, packed, 0, 0, signature), true);
assert.equal(minaSchnorrVerify(key, changedFields, packed, 0, 0, signature), false);
assert.equal(minaSchnorrVerify(key, fields, packed, 1, 0, signature), false);
assert.equal(minaSchnorrVerify(key, fields.subarray(0, 95), packed, 0, 0, signature), false);
assert.equal(minaSchnorrVerify(new Uint8Array(32), fields, packed, 0, 0, signature), false);
for (const wrongWidth of [key.subarray(0, 31), Buffer.concat([key, Buffer.alloc(1)])]) {
  assert.equal(minaSchnorrVerify(wrongWidth, fields, packed, 0, 0, signature), false);
}
for (const wrongWidth of [signature.subarray(0, 63), Buffer.concat([signature, Buffer.alloc(1)])]) {
  assert.equal(minaSchnorrVerify(key, fields, packed, 0, 0, wrongWidth), false);
}

console.log('Verified fixed o1js testnet signature through generated WASM and checked rejection cases');
