'use strict';

/**
 * Minimal CBOR (RFC 8949) decoder/encoder covering exactly what WebAuthn /
 * App Attest objects need: unsigned/negative integers, byte strings, text
 * strings, arrays, maps (integer or text keys), booleans and null.
 *
 * Deliberately strict: indefinite lengths, tags, floats and trailing bytes
 * are rejected so malformed attestation objects fail closed.
 */

const MAX_DEPTH = 32;
const MAX_ITEMS = 10000;

function decode(input) {
  if (!Buffer.isBuffer(input)) throw new Error('CBOR input must be a Buffer');
  const state = { buf: input, offset: 0, items: 0 };
  const value = readValue(state, 0);
  if (state.offset !== input.length) {
    throw new Error('CBOR trailing bytes after top-level value');
  }
  return value;
}

function readByte(state) {
  if (state.offset >= state.buf.length) throw new Error('CBOR unexpected end of input');
  return state.buf[state.offset++];
}

function readBytes(state, length) {
  if (length < 0 || state.offset + length > state.buf.length) {
    throw new Error('CBOR unexpected end of input');
  }
  const out = state.buf.subarray(state.offset, state.offset + length);
  state.offset += length;
  return Buffer.from(out);
}

// Reads the "argument" of a CBOR head byte (additional information).
function readArgument(state, info) {
  if (info < 24) return info;
  if (info === 24) return readByte(state);
  if (info === 25) {
    const b = readBytes(state, 2);
    return b.readUInt16BE(0);
  }
  if (info === 26) {
    const b = readBytes(state, 4);
    return b.readUInt32BE(0);
  }
  if (info === 27) {
    const b = readBytes(state, 8);
    const big = b.readBigUInt64BE(0);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error('CBOR integer exceeds safe range');
    }
    return Number(big);
  }
  // 28-30 reserved, 31 indefinite length: not accepted.
  throw new Error(`CBOR unsupported additional information ${info}`);
}

function readValue(state, depth) {
  if (depth > MAX_DEPTH) throw new Error('CBOR nesting too deep');
  if (++state.items > MAX_ITEMS) throw new Error('CBOR too many items');
  const head = readByte(state);
  const major = head >> 5;
  const info = head & 0x1f;

  switch (major) {
    case 0: // unsigned int
      return readArgument(state, info);
    case 1: // negative int
      return -1 - readArgument(state, info);
    case 2: // byte string
      return readBytes(state, readArgument(state, info));
    case 3: // text string
      return readBytes(state, readArgument(state, info)).toString('utf8');
    case 4: { // array
      const length = readArgument(state, info);
      const arr = new Array(length);
      for (let i = 0; i < length; i++) arr[i] = readValue(state, depth + 1);
      return arr;
    }
    case 5: { // map
      const length = readArgument(state, info);
      const map = new Map();
      for (let i = 0; i < length; i++) {
        const key = readValue(state, depth + 1);
        if (typeof key !== 'string' && typeof key !== 'number') {
          throw new Error('CBOR map key must be text or integer');
        }
        if (map.has(key)) throw new Error('CBOR duplicate map key');
        map.set(key, readValue(state, depth + 1));
      }
      return map;
    }
    case 7: { // simple values
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      throw new Error(`CBOR unsupported simple value ${info}`);
    }
    default:
      throw new Error(`CBOR unsupported major type ${major}`);
  }
}

function encodeHead(major, argument) {
  const mt = major << 5;
  if (argument < 24) return Buffer.from([mt | argument]);
  if (argument < 256) return Buffer.from([mt | 24, argument]);
  if (argument < 65536) {
    const b = Buffer.alloc(3);
    b[0] = mt | 25;
    b.writeUInt16BE(argument, 1);
    return b;
  }
  if (argument < 4294967296) {
    const b = Buffer.alloc(5);
    b[0] = mt | 26;
    b.writeUInt32BE(argument, 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = mt | 27;
  b.writeBigUInt64BE(BigInt(argument), 1);
  return b;
}

/**
 * Encodes Maps (or plain objects), arrays, Buffers, strings, integers,
 * booleans and null. Used by tests to build attestation/assertion fixtures;
 * the server itself only decodes.
 */
function encode(value) {
  if (value === null) return Buffer.from([0xf6]);
  if (value === true) return Buffer.from([0xf5]);
  if (value === false) return Buffer.from([0xf4]);
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new Error('CBOR encode: only integers');
    return value >= 0 ? encodeHead(0, value) : encodeHead(1, -1 - value);
  }
  if (Buffer.isBuffer(value)) {
    return Buffer.concat([encodeHead(2, value.length), value]);
  }
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeHead(3, bytes.length), bytes]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([encodeHead(4, value.length), ...value.map(encode)]);
  }
  if (value instanceof Map || (value && typeof value === 'object')) {
    const entries = value instanceof Map ? [...value.entries()] : Object.entries(value);
    const parts = [encodeHead(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(encode(k));
      parts.push(encode(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error(`CBOR encode: unsupported type ${typeof value}`);
}

module.exports = { decode, encode };
