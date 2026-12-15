import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const OK = 0;
const ERR = 1;
const SENTINEL = 0xa5;
const MAX_BUFFER_BYTES = 128;
const PAGE_BYTES = 64 * 1024;

const domains = [
  ['jubjub-auth', 'jubjub_auth', 'Jubjub SpendAuth', 'sapling-spend-auth', i => i * 3],
  ['jubjub-binding', 'jubjub_binding', 'Jubjub Binding', 'sapling-binding', () => 1],
  ['pallas-auth', 'pallas_auth', 'Pallas SpendAuth', 'orchard-spend-auth', () => 2],
  ['pallas-binding', 'pallas_binding', 'Pallas Binding', 'orchard-binding', () => 3],
];

assert.equal(process.argv.length, 3, 'usage: node reddsa-smoke.mjs module.wasm');
const wasm = new WebAssembly.Module(readFileSync(process.argv[2]));
assert.deepEqual(WebAssembly.Module.imports(wasm), [], 'bare module imports');
const exports = WebAssembly.Module.exports(wasm);

const expectedFunctions = [
  'bu_build_features', 'bu_build_version', 'bu_ed25519_sc_reduce64',
  'bu_free', 'bu_malloc', 'bu_rng_fill', 'bu_rng_is_seeded', 'bu_rng_seed',
  'bu_zk_version',
];
for (const [, name] of domains) {
  for (const suffix of ['pk', 'sign', 'verify']) {
    expectedFunctions.push(`bu_reddsa_${name}_${suffix}`);
  }
}
assert.deepEqual(
  exports.filter(entry => entry.kind === 'function').map(entry => entry.name).sort(),
  expectedFunctions.sort(),
);
assert.deepEqual(exports.filter(entry => entry.kind === 'memory').map(entry => entry.name), ['memory']);
const linkerGlobals = new Set(['__data_end', '__heap_base']);
for (const { name, kind } of exports) {
  assert.ok(kind === 'function' || kind === 'memory' || (kind === 'global' && linkerGlobals.has(name)), name);
}

const ffi = new WebAssembly.Instance(wasm, {}).exports;
const { memory } = ffi;
assert.ok(memory instanceof WebAssembly.Memory);
assert.equal(ffi.bu_zk_version(), 1);
assert.equal(ffi.bu_build_version(), 1);
assert.equal(ffi.bu_build_features(), 7);
assert.equal(ffi.bu_rng_is_seeded(), 0);

const owned = new Map();

function checkBounds(pointer, size, buffer) {
  assert.ok(pointer > 0 && pointer <= buffer.byteLength);
  assert.ok(size <= buffer.byteLength - pointer);
}

function view(block) {
  assert.equal(owned.get(block.pointer), block, 'expected a live owned block');
  const buffer = memory.buffer;
  checkBounds(block.pointer, block.size, buffer);
  return new Uint8Array(buffer, block.pointer, block.size);
}

function allocate(size) {
  assert.ok(Number.isInteger(size) && size > 0 && size <= MAX_BUFFER_BYTES);
  const pointer = ffi.bu_malloc(size) >>> 0;
  checkBounds(pointer, size, memory.buffer);
  for (const other of owned.values()) {
    assert.ok(pointer + size <= other.pointer || other.pointer + other.size <= pointer);
  }
  const block = { pointer, size };
  owned.set(pointer, block);
  assert.ok(view(block).every(byte => byte === 0), 'expected zeroed allocation');
  return block;
}

function freeAll() {
  for (const block of owned.values()) {
    view(block).fill(0);
    ffi.bu_free(block.pointer, block.size);
    owned.delete(block.pointer);
  }
  assert.equal(owned.size, 0);
}

function putFixed(bytes, width) {
  assert.ok(bytes instanceof Uint8Array && bytes.length === width, 'wrong fixed field width');
  const block = allocate(width);
  view(block).set(bytes);
  return block;
}

function putMessage(bytes) {
  assert.ok(bytes instanceof Uint8Array && bytes.length <= MAX_BUFFER_BYTES, 'wrong message width');
  const block = allocate(Math.max(1, bytes.length));
  view(block).set(bytes);
  return block;
}

function status(fn, expected, label, unchanged, ...args) {
  const before = unchanged.map(block => view(block).slice());
  assert.equal(fn(...args), expected, label);
  for (const [index, block] of unchanged.entries()) {
    assert.deepEqual(view(block).slice(), before[index], label + ' input');
  }
}

function output(block, bytes) {
  const actual = view(block);
  assert.equal(actual[0], SENTINEL, 'output leading sentinel');
  assert.deepEqual(actual.slice(1, -1), bytes, 'output bytes');
  assert.equal(actual[actual.length - 1], SENTINEL, 'output trailing sentinel');
}

function fixtureRow(row, label) {
  const [id, pk, sig, zeroPk, emptySig, extra] = row.split(' ');
  assert.equal(id, label);
  assert.equal(extra, undefined);
  return [pk, sig, zeroPk, emptySig].map((hex, i) => {
    assert.ok(hex && hex.length === (i % 2 === 0 ? 64 : 128) && /^[0-9a-f]+$/.test(hex));
    return Uint8Array.from(Buffer.from(hex, 'hex'));
  });
}

const rows = readFileSync(new URL('../reddsa/wasm-verify/native-c-kat.txt', import.meta.url), 'utf8')
  .trimEnd().split('\n');
assert.equal(rows.length, domains.length);

function checkDomain(domain, row, growMemory) {
  const [id, symbol, name, message, randomByte] = domain;
  const prefix = 'bu_reddsa_' + symbol + '_';
  const [pk, sign, verify] = ['pk', 'sign', 'verify'].map(suffix => ffi[prefix + suffix]);
  const [expectedPk, expectedSig, zeroPk, emptySig] = fixtureRow(row, id);

  const keyBytes = new Uint8Array(32);
  keyBytes[0] = 1;
  const key = putFixed(keyBytes, 32);
  const zero = putFixed(new Uint8Array(32), 32);
  const randomness = putFixed(Uint8Array.from({ length: 80 }, (_, i) => randomByte(i)), 80);
  const msgBytes = Uint8Array.from(Buffer.from(message, 'ascii'));
  const msg = putMessage(msgBytes);
  const changed = putMessage(Uint8Array.from([...msgBytes, 0x21]));
  const empty = putMessage(new Uint8Array(0));
  const publicKey = allocate(34);
  const sig = allocate(66);
  const publicKeyOut = publicKey.pointer + 1;
  const sigOut = sig.pointer + 1;
  view(publicKey).fill(SENTINEL);
  view(sig).fill(SENTINEL);

  if (growMemory) {
    const size = memory.buffer.byteLength;
    assert.equal(memory.grow(1), size / PAGE_BYTES);
    assert.equal(memory.buffer.byteLength, size + PAGE_BYTES);
    assert.deepEqual(view(key).slice(), keyBytes, 'live input after memory growth');
    assert.ok(view(sig).every(byte => byte === SENTINEL), 'live sentinel after memory growth');
  }

  status(pk, ERR, 'null public key input', [publicKey], 0, publicKeyOut);
  status(pk, ERR, 'null public key output', [key], key.pointer, 0);
  status(pk, OK, 'zero public key', [zero], zero.pointer, publicKeyOut);
  output(publicKey, zeroPk);
  status(pk, OK, 'fixture public key', [key], key.pointer, publicKeyOut);
  output(publicKey, expectedPk);

  const p = [key.pointer, msg.pointer, msgBytes.length, randomness.pointer, sigOut];
  for (const index of [0, 1, 3, 4]) {
    const nullArgument = p.slice();
    nullArgument[index] = 0;
    status(sign, ERR, 'null signing argument', [key, msg, randomness, sig], ...nullArgument);
  }
  status(sign, ERR, 'zero signing key', [zero, msg, randomness, sig], zero.pointer, ...p.slice(1));

  const malformed = putFixed(new Uint8Array(32).fill(0xff), 32);
  if (id.startsWith('pallas-')) {
    status(pk, ERR, 'noncanonical key derivation', [malformed, publicKey], malformed.pointer, publicKeyOut);
    status(sign, ERR, 'noncanonical signing key', [malformed, msg, randomness, sig], malformed.pointer, ...p.slice(1));
  }

  status(sign, OK, 'fixed message signature', [key, msg, randomness], ...p);
  output(sig, expectedSig);
  const q = [publicKeyOut, msg.pointer, msgBytes.length, sigOut];
  status(verify, OK, 'fixed message signature verification', [publicKey, msg, sig], ...q);
  status(verify, ERR, 'changed message', [publicKey, changed, sig], publicKeyOut, changed.pointer, changed.size, sigOut);
  status(verify, ERR, 'malformed compressed public key', [malformed, msg, sig], malformed.pointer, ...q.slice(1));
  for (const index of [0, 1, 3]) {
    const nullArgument = q.slice();
    nullArgument[index] = 0;
    status(verify, ERR, 'null verification argument', [publicKey, msg, sig], ...nullArgument);
  }
  const badSignatureBytes = expectedSig.slice();
  badSignatureBytes.fill(0xff, 32);
  const badSignature = putFixed(badSignatureBytes, 64);
  status(verify, ERR, 'malformed signature scalar', [publicKey, msg, badSignature], ...q.slice(0, 3), badSignature.pointer);

  status(sign, OK, 'empty message signature', [key, empty, randomness], key.pointer, empty.pointer, 0, randomness.pointer, sigOut);
  output(sig, emptySig);
  status(verify, OK, 'empty message verification', [publicKey, empty, sig], publicKeyOut, empty.pointer, 0, sigOut);
  return 'Matched bare RedDSA WASM to the native C fixture for ' + name;
}

for (const [width, badSizes] of [[32, [31, 33]], [64, [63, 65]], [80, [79, 81]]]) {
  for (const size of badSizes) {
    assert.throws(() => putFixed(new Uint8Array(size), width), /wrong fixed field width/);
    assert.equal(owned.size, 0);
  }
}
assert.throws(() => putMessage(new Uint8Array(MAX_BUFFER_BYTES + 1)), /wrong message width/);
assert.equal(owned.size, 0);

const markers = domains.map((domain, index) => {
  try {
    return checkDomain(domain, rows[index], index === 0);
  } finally {
    freeAll();
  }
});
assert.equal(ffi.bu_rng_is_seeded(), 0);
console.log('Verified zero-import bare RedDSA WASM with 21 function exports and version/features 1/1/7');
console.log(markers.join('\n'));
console.log('Checked RedDSA statuses, preserved caller inputs and output bounds, and freed every allocation');
