import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const WASM_PAGE_BYTES = 64 * 1024;
const MAX_BUFFER_BYTES = 128;
const CURVE_OK = 0;
const CURVE_NULL = 1;
const CURVE_BUFFER = 5;
const RNG_OK = 0;
const RNG_ERR = 1;
const RNG_ALREADY = 2;
const SENTINEL = 0xa5;

assert.ok(process.argv.length <= 3, 'usage: node smoke.mjs [module.wasm]');
const artifact = process.argv[2] ?? new URL(
  './target/wasm32-unknown-unknown/release/bu_bare_ffi.wasm',
  import.meta.url,
);
const module = new WebAssembly.Module(readFileSync(artifact));
assert.deepEqual(WebAssembly.Module.imports(module), [], 'bare module imports');
const exports = WebAssembly.Module.exports(module);
const functionNames = [
  'bu_build_features', 'bu_build_version', 'bu_ed25519_sc_reduce64',
  'bu_free', 'bu_malloc', 'bu_rng_fill', 'bu_rng_is_seeded', 'bu_rng_seed',
  'bu_zk_version',
];
assert.deepEqual(
  exports.filter(entry => entry.kind === 'function').map(entry => entry.name).sort(),
  functionNames,
);
assert.deepEqual(
  exports.filter(entry => entry.kind === 'memory').map(entry => entry.name),
  ['memory'],
);
const linkerGlobals = new Set(['__data_end', '__heap_base']);
for (const { name, kind } of exports) {
  assert.ok(
    kind === 'function' || kind === 'memory' || (kind === 'global' && linkerGlobals.has(name)),
    `unexpected module export: ${name}`,
  );
}

const ffi = new WebAssembly.Instance(module, {}).exports;
const { memory } = ffi;
assert.ok(memory instanceof WebAssembly.Memory);
assert.equal(ffi.bu_zk_version(), 1);
assert.equal(ffi.bu_build_version(), 1);
assert.equal(ffi.bu_build_features(), 7);
assert.equal(ffi.bu_malloc(0) >>> 0, 0);
ffi.bu_free(0, 0);

const owned = new Map();
function checkBounds(pointer, size, buffer) {
  assert.ok(pointer > 0 && pointer <= buffer.byteLength);
  assert.ok(size <= buffer.byteLength - pointer);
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
  assert.ok(view(block).every(byte => byte === 0), 'zeroed allocation');
  return block;
}
function view(block) {
  assert.equal(owned.get(block.pointer), block, 'expected an owned buffer');
  const buffer = memory.buffer;
  checkBounds(block.pointer, block.size, buffer);
  return new Uint8Array(buffer, block.pointer, block.size);
}

function littleEndian(value, width) {
  const bytes = new Uint8Array(width);
  for (let index = 0; index < bytes.length; index++) {
    bytes[index] = Number(value & 255n);
    value >>= 8n;
  }
  assert.equal(value, 0n, 'value exceeds fixed width');
  return bytes;
}
function fromLittleEndian(bytes) {
  let value = 0n;
  for (let index = bytes.length - 1; index >= 0; index--) {
    value = (value << 8n) | BigInt(bytes[index]);
  }
  return value;
}
function requireHex(bytes, expected) {
  assert.equal(Buffer.from(bytes).toString('hex'), expected);
}

try {
  const input = allocate(65);
  const output = allocate(40);
  const seed = allocate(33);
  const random = allocate(40);
  const allOnes = new Uint8Array(64).fill(255);
  view(input).set(allOnes);
  view(output).fill(SENTINEL);

  const oldSize = memory.buffer.byteLength;
  assert.equal(memory.grow(1), oldSize / WASM_PAGE_BYTES);
  assert.equal(memory.buffer.byteLength, oldSize + WASM_PAGE_BYTES);
  assert.deepEqual(view(input).slice(0, 64), allOnes);
  assert.ok(view(output).every(byte => byte === SENTINEL));

  const before = view(output).slice();
  for (const [pointer, inputLen, outPointer, outputLen, status] of [
    [input.pointer, 63, output.pointer, 32, CURVE_BUFFER],
    [input.pointer, 65, output.pointer, 32, CURVE_BUFFER],
    [input.pointer, 64, output.pointer, 31, CURVE_BUFFER],
    [0, 64, output.pointer, 32, CURVE_NULL],
    [input.pointer, 64, 0, 32, CURVE_NULL],
  ]) {
    assert.equal(ffi.bu_ed25519_sc_reduce64(pointer, inputLen, outPointer, outputLen), status);
    assert.deepEqual(view(output).slice(), before);
  }

  const order = (1n << 252n) + 27742317777372353535851937790883648493n;
  const inputs = [
    allOnes,
    new Uint8Array(64),
    littleEndian(order - 1n, 64),
    littleEndian(order, 64),
    littleEndian(order + 1n, 64),
    Uint8Array.from({ length: 64 }, (_, index) => (index * 17 + 3) & 255),
  ];
  const reduced = [];
  for (const wide of inputs) {
    view(input).set(wide);
    assert.equal(
      ffi.bu_ed25519_sc_reduce64(input.pointer, 64, output.pointer, output.size),
      CURVE_OK,
    );
    const result = view(output).slice(0, 32);
    assert.deepEqual(result, littleEndian(fromLittleEndian(wide) % order, 32));
    assert.deepEqual(view(input).slice(0, 64), wide);
    assert.deepEqual(view(output).slice(32), before.slice(32));
    reduced.push(result);
  }
  requireHex(reduced[0], '000f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903');

  view(random).fill(SENTINEL);
  const untouched = view(random).slice();
  assert.equal(ffi.bu_rng_is_seeded(), 0);
  assert.equal(ffi.bu_rng_fill(0, 32), RNG_ERR);
  assert.equal(ffi.bu_rng_fill(random.pointer, 0), RNG_ERR);
  assert.equal(ffi.bu_rng_fill(random.pointer, 32), RNG_ERR);
  assert.deepEqual(view(random).slice(), untouched);
  assert.equal(ffi.bu_rng_seed(0, 32), RNG_ERR);
  assert.equal(ffi.bu_rng_seed(seed.pointer, 32), RNG_ERR);

  view(seed).set(Uint8Array.from({ length: 32 }, (_, index) => index + 1));
  assert.equal(ffi.bu_rng_seed(seed.pointer, 31), RNG_ERR);
  assert.equal(ffi.bu_rng_seed(seed.pointer, 33), RNG_ERR);
  assert.equal(ffi.bu_rng_is_seeded(), 0);
  assert.equal(ffi.bu_rng_seed(seed.pointer, 32), RNG_OK);
  assert.equal(ffi.bu_rng_is_seeded(), 1);
  view(seed).fill(0x77);
  assert.equal(ffi.bu_rng_seed(seed.pointer, 32), RNG_ALREADY);

  for (const expected of [
    'b1697e9fc6461e1983d131cf69691ca1a7a3fc134f149880e8bb2b5d2365e103',
    '0f6ae77c4dc90b31073aa31a94c9be897b89a6702aa6c1c983b1ab2251676120',
  ]) {
    assert.equal(ffi.bu_rng_fill(random.pointer, 32), RNG_OK);
    requireHex(view(random).slice(0, 32), expected);
    assert.deepEqual(view(random).slice(32), untouched.slice(32));
  }
} finally {
  for (const block of owned.values()) {
    view(block).fill(0);
    ffi.bu_free(block.pointer, block.size);
    owned.delete(block.pointer);
  }
}
assert.equal(owned.size, 0);
console.log('Verified bare Wasm FFI exports and version/features 1/1/7');
console.log('Verified Ed25519 scalar reduction against BigInt and backed status checks');
console.log('Verified checked RNG seeding and deterministic fills');
console.log('Verified bounded allocation and fresh views after memory growth');
