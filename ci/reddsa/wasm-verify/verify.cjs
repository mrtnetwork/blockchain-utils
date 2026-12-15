'use strict';

const fs = require('node:fs');
const path = require('node:path');

const domains = [
  ['jubjub-auth', 'JubjubAuth', 'Jubjub SpendAuth', 'sapling-spend-auth', i => i * 3],
  ['jubjub-binding', 'JubjubBinding', 'Jubjub Binding', 'sapling-binding', () => 1],
  ['pallas-auth', 'PallasAuth', 'Pallas SpendAuth', 'orchard-spend-auth', () => 2],
  ['pallas-binding', 'PallasBinding', 'Pallas Binding', 'orchard-binding', () => 3],
];

function check(condition, label) {
  if (!condition) {
    throw new Error(label);
  }
}

function bytesEqual(a, b) {
  return a instanceof Uint8Array && a.length === b.length && a.every((byte, i) => byte === b[i]);
}

function call(fn, label, ...args) {
  const inputs = args.map(arg => arg instanceof Uint8Array ? arg.slice() : null);
  try {
    return fn(...args);
  } finally {
    check(inputs.every((input, i) => !input || bytesEqual(args[i], input)), label + ' changed a caller input');
  }
}

function expectThrow(expected, fn, label, ...args) {
  try {
    call(fn, label, ...args);
  } catch (error) {
    check(error === expected, label + ' returned the wrong error');
    return;
  }
  throw new Error(label + ' should have thrown');
}

function fixtureRow(row, name) {
  const [id, pk, sig, zeroPk, emptySig, extra] = row.split(' ');
  check(id === name && extra === undefined, name + ' fixture layout');
  return [pk, sig, zeroPk, emptySig].map((hex, i) => {
    const digits = i % 2 === 0 ? 64 : 128;
    check(hex && hex.length === digits && /^[0-9a-f]+$/.test(hex), name + ' fixture encoding');
    return Buffer.from(hex, 'hex');
  });
}

function testDomain(wasm, domain, row) {
  const [id, exportPart, name, message, randomByte] = domain;
  const prefix = 'reddsa' + exportPart;
  for (const suffix of ['Pk', 'Sign', 'Verify']) {
    check(typeof wasm[prefix + suffix] === 'function', prefix + suffix + ' export');
  }
  const pk = (label, ...args) => call(wasm[prefix + 'Pk'], name + ' ' + label, ...args);
  const sign = (label, ...args) => call(wasm[prefix + 'Sign'], name + ' ' + label, ...args);
  const verify = (label, ...args) => call(wasm[prefix + 'Verify'], name + ' ' + label, ...args);
  const [expectedPk, expectedSig, expectedZeroPk, expectedEmptySig] = fixtureRow(row, id);
  const key = new Uint8Array(32);
  key[0] = 1;
  const zero = new Uint8Array(32);
  const msg = Uint8Array.from(Buffer.from(message, 'ascii'));
  const empty = new Uint8Array();
  const random = Uint8Array.from({ length: 80 }, (_, i) => randomByte(i));

  const publicKey = pk('public key', key);
  const signature = sign('signature', key, msg, random);
  const emptySig = sign('empty-message signature', key, empty, random);
  check(bytesEqual(publicKey, expectedPk), name + ' public key KAT');
  check(bytesEqual(signature, expectedSig), name + ' signature KAT');
  check(bytesEqual(emptySig, expectedEmptySig), name + ' empty-message signature KAT');
  check(bytesEqual(pk('zero-secret public key', zero), expectedZeroPk), name + ' zero-secret public key KAT');
  check(verify('verify signature', publicKey, msg, signature) === true, name + ' valid signature');
  check(verify('verify empty message', publicKey, empty, emptySig) === true, name + ' valid empty-message signature');

  const errorPk = (error, label, ...args) => expectThrow(error, wasm[prefix + 'Pk'], name + ' ' + label, ...args);
  const errorSign = (error, label, ...args) => expectThrow(error, wasm[prefix + 'Sign'], name + ' ' + label, ...args);
  for (const width of [31, 33]) {
    const badKey = new Uint8Array(width);
    errorPk('sk', 'bad key width', badKey);
    errorSign('sk', 'bad key width before missing randomness', badKey, msg);
  }
  const randomnessError = 'rand must be 80 bytes';
  errorSign(randomnessError, 'missing randomness', key, msg);
  errorSign(randomnessError, 'null randomness', key, msg, null);
  for (const width of [0, 79, 81]) {
    errorSign(randomnessError, 'bad randomness width', key, msg, new Uint8Array(width));
  }
  errorSign('sign', 'zero-secret signature', zero, msg, random);
  if (id.startsWith('pallas-')) {
    const noncanonical = new Uint8Array(32).fill(0xff);
    errorPk('pk', 'noncanonical scalar public key', noncanonical);
    errorSign('sign', 'noncanonical scalar signature', noncanonical, msg, random);
  }

  const changed = Uint8Array.from([...msg, 0x21]);
  check(verify('changed message', publicKey, changed, signature) === false, name + ' rejects changed message');
  for (const width of [31, 33]) {
    check(verify('bad public key width', new Uint8Array(width), msg, signature) === false, name + ' rejects bad public key width');
  }
  const malformedPk = new Uint8Array(32).fill(0xff);
  check(verify('malformed compressed public key', malformedPk, msg, signature) === false, name + ' rejects malformed compressed public key');
  for (const width of [63, 65]) {
    check(verify('bad signature width', publicKey, msg, new Uint8Array(width)) === false, name + ' rejects bad signature width');
  }
  const malformedSig = signature.slice();
  malformedSig.fill(0xff, 32);
  check(verify('noncanonical signature scalar', publicKey, msg, malformedSig) === false, name + ' rejects noncanonical signature scalar');

  return 'Matched generated RedDSA WASM to the native C baseline and current fixture for ' + name;
}

check(process.argv.length === 3 && path.isAbsolute(process.argv[2]), 'Expected an absolute generated module path');
const wasm = require(process.argv[2]);
const rows = fs.readFileSync(path.join(__dirname, 'native-c-kat.txt'), 'utf8').trimEnd().split('\n');
check(rows.length === domains.length, 'Expected four fixture domains');
const markers = domains.map((domain, index) => testDomain(wasm, domain, rows[index]));
markers.push('Checked RedDSA WASM input preservation and signing errors versus verification false');
console.log(markers.join('\n'));
