'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');

const TRANSPARENT = Buffer.from('050000800a27a726b4d0d6c200000000000000000000000000', 'hex');
const TRANSPARENT_DIGESTS = Buffer.from(
  'df7658cf55510d71cf17d5ad45924b1485ff2bb385aa2d16ef53c61f726d6b8e' +
  '0a5a5c39c72f6cdab17c5a43f2e5b0ee82d9e0fbc0294f30868e55a1dfc0330f',
  'hex',
);
const ORCHARD_DIGESTS = Buffer.from(
  '30ed3526ca1d252fb50f0ef02aad729e2b5e62645f0144d58d2219d2d858d9b4' +
  '97894d402cb22a00c0ebe11b4e182f81366972ecc567f8bbd5b7e47b08c6ea61',
  'hex',
);

// One structurally framed NU5 Orchard action with public Pallas generator keys.
function orchardWire() {
  const generator = Buffer.from('00000000ed302d991bf94c09fc98462200000000000000000000000000000040', 'hex');
  const action = Buffer.alloc(820);
  generator.copy(action, 64);
  generator.copy(action, 128);
  return Buffer.concat([
    TRANSPARENT.subarray(0, 24),
    Buffer.of(1),
    action,
    Buffer.of(3),
    Buffer.alloc(40),
    Buffer.of(1, 0x42),
    Buffer.alloc(128),
  ]);
}

function offsetWire(wire) {
  const backing = new Uint8Array(wire.length + 7).fill(0xa5);
  const view = backing.subarray(3, 3 + wire.length);
  view.set(wire);
  return { backing, view };
}

function checkResult(call, wire, expected) {
  const { backing, view } = offsetWire(wire);
  const before = backing.slice();
  const first = call(view);
  const second = call(view);
  assert.ok(first instanceof Uint8Array && second instanceof Uint8Array);
  assert.equal(first.length, 64);
  assert.equal(second.length, 64);
  assert.deepEqual(Buffer.from(first), expected);
  assert.deepEqual(Buffer.from(second), expected);
  assert.notEqual(first.buffer, second.buffer);

  first[0] ^= 1;
  first[63] ^= 1;
  assert.deepEqual(Buffer.from(second), expected);
  assert.deepEqual(backing, before);
}

function checkError(call, wire, expected) {
  const { backing, view } = offsetWire(wire);
  const before = backing.slice();
  assert.throws(() => call(view), error => error === expected);
  assert.deepEqual(backing, before);
}

function main() {
  assert.equal(process.argv.length, 3);
  const modulePath = process.argv[2];
  assert.ok(path.isAbsolute(modulePath));
  const { zcashV5TransactionDigests } = require(modulePath);
  assert.equal(typeof zcashV5TransactionDigests, 'function');

  checkResult(zcashV5TransactionDigests, TRANSPARENT, TRANSPARENT_DIGESTS);
  checkResult(zcashV5TransactionDigests, orchardWire(), ORCHARD_DIGESTS);

  checkError(zcashV5TransactionDigests, TRANSPARENT.subarray(0, -1), 'invalid length');
  checkError(
    zcashV5TransactionDigests,
    Buffer.concat([TRANSPARENT, Buffer.of(0)]),
    'invalid length',
  );
  const badGroup = Buffer.from(TRANSPARENT);
  badGroup[4] ^= 1;
  checkError(zcashV5TransactionDigests, badGroup, 'invalid encoding');
  const unsupportedBranch = Buffer.from(TRANSPARENT);
  unsupportedBranch[8] ^= 1;
  checkError(zcashV5TransactionDigests, unsupportedBranch, 'unsupported operation');

  console.log('ZIP244 generated WASM matched transparent and Orchard digest bytes');
  console.log('ZIP244 generated WASM preserved offset inputs and returned independent buffers');
  console.log('ZIP244 generated WASM reported expected wire errors');
}

try {
  main();
} catch {
  console.error('ZIP244 generated WASM assertions failed');
  process.exitCode = 1;
}
