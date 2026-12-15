'use strict';

const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { readFileSync, statSync, writeFileSync } = require('node:fs');
const { join, resolve } = require('node:path');

function readExact(directory, name, length) {
  const path = join(directory, name);
  assert.equal(statSync(path).size, length);
  const bytes = readFileSync(path);
  assert.equal(bytes.length, length);
  return bytes;
}

assert.equal(process.argv.length, 4);
const wasm = require(resolve(process.argv[2]));
const directory = resolve(process.argv[3]);
const packet = readExact(directory, 'packet.bin', 2618);
const verifiers = readExact(directory, 'verifiers.bin', 1346);
assert.equal(packet[97], 0);
const handle = wasm.aleoSetParams(readExact(directory, 'params.bin', 72353156));
assert(Number.isInteger(handle) && handle > 0);
console.log('UPGRADE_NODE generated WASM loaded authenticated params');

const reject = (inputs, keys, entropy, expected) => {
  assert.throws(
    () => wasm.aleoProveUpgradeTransaction(handle, inputs, keys, entropy),
    error => error === expected,
  );
};
const rejectEntropy = Buffer.alloc(32, 1);
const badLength = 'bad transaction input length';
const badInput = 'invalid transaction input';
let transaction;
let saved;
try {
  reject(packet.subarray(0, -1), verifiers, rejectEntropy, badLength);
  reject(Buffer.concat([packet, Buffer.alloc(1)]), verifiers, rejectEntropy, badLength);
  reject(packet, verifiers.subarray(0, -1), rejectEntropy, badLength);
  reject(packet, Buffer.concat([verifiers, Buffer.alloc(1)]), rejectEntropy, badLength);
  reject(packet, verifiers, rejectEntropy.subarray(0, -1), badLength);
  reject(packet, verifiers, Buffer.alloc(33, 1), badLength);
  reject(packet, verifiers, Buffer.alloc(32), badInput);

  const wrongVersion = Buffer.from(packet);
  wrongVersion[0] = 2;
  reject(wrongVersion, verifiers, rejectEntropy, 'bad transaction version or params version');

  const badNonce = Buffer.from(packet);
  badNonce.fill(0xff, 33, 65);
  reject(badNonce, verifiers, rejectEntropy, badInput);

  const otherOwner = Buffer.from(packet);
  otherOwner.fill(0, 1, 33);
  otherOwner[1] = 2;
  reject(otherOwner, verifiers, rejectEntropy, badInput);

  const otherRoot = Buffer.from(packet);
  otherRoot.fill(0, 65, 97);
  otherRoot[65] = 1;
  assert(!otherRoot.subarray(65, 97).equals(packet.subarray(65, 97)));
  reject(otherRoot, verifiers, rejectEntropy, badInput);

  const entropy = randomBytes(32);
  assert(!entropy.equals(Buffer.alloc(32)));
  transaction = wasm.aleoProveUpgradeTransaction(handle, packet, verifiers, entropy);
  assert(transaction instanceof Uint8Array);
  assert.equal(transaction.byteLength, 2019);
  saved = Buffer.from(transaction);
} finally {
  wasm.aleoParamsFree(handle);
}
reject(packet, verifiers, rejectEntropy, 'bad params handle');
assert.deepEqual(Buffer.from(transaction), saved);
writeFileSync(join(directory, 'transaction.bin'), transaction, { flag: 'wx', mode: 0o600 });
console.log('UPGRADE_NODE generated WASM rejection and owned result matched');
