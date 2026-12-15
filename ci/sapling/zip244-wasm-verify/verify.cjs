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

// Public ZIP 244 vector [4] packaged in zcash_primitives 0.31.0.
// The MIT License (MIT)
//
// Copyright (c) 2017-2019 Electric Coin Company
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.
const SIGNATURE_WIRE = Buffer.from(
  '050000800a27a726b4d0d6c2ff6acc0ffc2e490d03146b9d49dd8c7835f43a37dca0787e3ec9f6' +
  '605223d5ba7ae0ab9025b73bc03f7fac36c009636363635100635365bca7e54cc1a12d127b57c8' +
  '138976e791013b015f06a624f521b6ee04ec980893c7e5e01a3362035904ac000053d7445fe2d0' +
  '9130f63511da54832de9136b39f4599f5aa5dfbb45da60cdceab7eefde89be63f3f7c00452006a' +
  'ace1405def0244fd7f99b67d040004630063ac12f6465073e1020009636a5351520065ac650000' +
  '00',
  'hex',
);
const SHIELDED_SIGNATURE_DIGEST = Buffer.from('a960f4baa5f4331f4dadc374566bc047e7c07153b0385a587a2be86a518ab5d3', 'hex');
const ALL_SIGNATURE_DIGEST = Buffer.from('8f607656c52d9ad2231120c24faa7b6855ae571bee46e61d76a25cffb2bb4fcb', 'hex');
const ACP_SIGNATURE_DIGEST = Buffer.from('62eada92bbc5af09ab7b95834ae6ba413b17cdf196a6f99c541b710ddacfa545', 'hex');
const SINGLE_ACP_SIGNATURE_DIGEST = Buffer.from('1de607f188a40b5c152226d94e44411b6902947d42fbb25fb86c9a4e77a4f35b', 'hex');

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
  assert.equal(first.length, expected.length);
  assert.equal(second.length, expected.length);
  assert.deepEqual(Buffer.from(first), expected);
  assert.deepEqual(Buffer.from(second), expected);
  assert.notEqual(first.buffer, second.buffer);

  first[0] ^= 1;
  first[first.length - 1] ^= 1;
  assert.deepEqual(Buffer.from(second), expected);
  assert.deepEqual(backing, before);
}

function checkError(call, wire, expected) {
  const { backing, view } = offsetWire(wire);
  const before = backing.slice();
  assert.throws(() => call(view), error => error === expected);
  assert.deepEqual(backing, before);
}

function signatureRequest(kind, records, pool, target) {
  const header = Buffer.alloc(2 + (target ? 5 : 0) + (kind === 2 ? 0 : 2) + 8);
  header[0] = 1;
  header[1] = kind;
  let index = 2;
  if (target) {
    header[index] = target.hashType;
    header.writeUInt32LE(target.index, index + 1);
    index += 5;
  }
  if (kind !== 2) {
    header.writeUInt16LE(records.length, index);
    index += 2;
  }
  header.writeBigUInt64LE(BigInt(pool.length), index);
  const descriptors = records.map(record => {
    const bytes = Buffer.alloc(56);
    record.outpoint.copy(bytes);
    bytes.writeBigUInt64LE(record.amount, 36);
    bytes.writeBigUInt64LE(record.offset, 44);
    bytes.writeUInt32LE(record.length, 52);
    return bytes;
  });
  return Buffer.concat([header, ...descriptors, pool]);
}

function checkSignatureResult(call, wire, request, expected) {
  const { backing, view } = offsetWire(request);
  const before = backing.slice();
  checkResult(tx => call(tx, view), wire, expected);
  assert.deepEqual(backing, before);
}

function checkSignatureError(call, wire, request, expected) {
  const { backing, view } = offsetWire(request);
  const before = backing.slice();
  checkError(tx => call(tx, view), wire, expected);
  assert.deepEqual(backing, before);
}

function verifySignatures(call) {
  assert.equal(typeof call, 'function');
  const wire = SIGNATURE_WIRE;
  const records = [
    { outpoint: wire.subarray(21, 57), amount: 1_848_924_248_978_091n, offset: 0n, length: 3 },
    { outpoint: wire.subarray(71, 107), amount: 447_389_782_351_145n, offset: 3n, length: 2 },
    { outpoint: wire.subarray(116, 152), amount: 620_151_782_842_275n, offset: 5n, length: 0 },
  ];
  const pool = Buffer.of(0xac, 0, 0, 0x65, 0x65);
  const zero = signatureRequest(0, [], Buffer.alloc(0));
  const shielded = signatureRequest(0, records, pool);
  const ordered = signatureRequest(1, records, pool, { hashType: 0x01, index: 0 });
  const orderedAcp = signatureRequest(1, records, pool, { hashType: 0x81, index: 0 });
  const selected = signatureRequest(2, [records[0]], pool.subarray(0, 3), { hashType: 0x81, index: 0 });
  const shifted = signatureRequest(
    2,
    [{ ...records[0], offset: 1n }],
    Buffer.of(0x42, 0xac, 0, 0, 0x24),
    { hashType: 0x83, index: 0 },
  );
  assert.deepEqual(
    [zero, shielded, ordered, orderedAcp, selected, shifted].map(request => request.length),
    [12, 185, 190, 190, 74, 76],
  );
  checkSignatureResult(call, TRANSPARENT, zero, TRANSPARENT_DIGESTS.subarray(0, 32));
  checkSignatureResult(call, wire, shielded, SHIELDED_SIGNATURE_DIGEST);
  checkSignatureResult(call, wire, ordered, ALL_SIGNATURE_DIGEST);
  checkSignatureResult(call, wire, orderedAcp, ACP_SIGNATURE_DIGEST);
  checkSignatureResult(call, wire, selected, ACP_SIGNATURE_DIGEST);
  checkSignatureResult(call, wire, shifted, SINGLE_ACP_SIGNATURE_DIGEST);

  const unknownVersion = Buffer.from(selected);
  unknownVersion[0] = 2;
  const unknownKind = Buffer.from(selected);
  unknownKind[1] = 3;
  const unknownHashType = Buffer.from(selected);
  unknownHashType[2] = 0x84;
  const selectedWithoutAcp = Buffer.from(selected);
  selectedWithoutAcp[2] = 0x01;
  const wrongOutpoint = Buffer.from(selected);
  wrongOutpoint[50] ^= 1;
  const wrongIndex = Buffer.from(selected);
  wrongIndex.writeUInt32LE(1, 3);
  const badOffset = Buffer.from(selected);
  badOffset.writeBigUInt64LE(3n, 59);
  const unmatchedSingle = signatureRequest(
    2,
    [{ ...records[2], offset: 0n }],
    Buffer.alloc(0),
    { hashType: 0x83, index: 2 },
  );
  for (const [request, error] of [
    [unknownVersion, 'unsupported operation'],
    [unknownKind, 'invalid encoding'],
    [unknownHashType, 'invalid encoding'],
    [selectedWithoutAcp, 'invalid encoding'],
    [wrongOutpoint, 'invalid encoding'],
    [wrongIndex, 'invalid encoding'],
    [unmatchedSingle, 'invalid encoding'],
    [badOffset, 'invalid length'],
    [selected.subarray(0, -1), 'invalid length'],
    [Buffer.concat([selected, Buffer.of(0)]), 'invalid length'],
    [zero, 'invalid length'],
  ]) {
    checkSignatureError(call, wire, request, error);
  }
  checkSignatureError(call, wire.subarray(0, -1), selected, 'invalid length');
}

function main() {
  const signatures = process.argv.length === 4 && process.argv[3] === '--signature-digest';
  assert.ok(process.argv.length === 3 || signatures);
  const modulePath = process.argv[2];
  assert.ok(path.isAbsolute(modulePath));
  const { zcashV5TransactionDigests, zcashV5SignatureDigest } = require(modulePath);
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

  if (signatures) {
    verifySignatures(zcashV5SignatureDigest);
  }
  console.log('ZIP244 generated WASM matched transparent and Orchard digest bytes');
  console.log('ZIP244 generated WASM preserved offset inputs and returned independent buffers');
  console.log('ZIP244 generated WASM reported expected wire errors');
  if (signatures) {
    console.log('ZIP244 generated WASM matched shielded and transparent signature digests and checked request framing');
  }
}

try {
  main();
} catch {
  console.error('ZIP244 generated WASM assertions failed');
  process.exitCode = 1;
}
