// Shared strict-JSON, RFC 8785 canonical JSON and BLAKE2b-256 primitives.
//
// Used by both the hetu-verdict/1 evaluator (independent.mjs) and the
// witness/attestation validator (witness_independent.mjs). Node built-ins only.

export const MAX_SAFE = 9007199254740991n;
export const ASCII_DIGITS = new Set("0123456789".split(""));

export class InputError extends Error {
  constructor(code, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
    this.detail = detail;
  }
}

export function fail(code, detail = "") {
  throw new InputError(code, detail);
}

export function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function isInt(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

export function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function hasLoneSurrogate(text) {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= text.length) return true;
      const next = text.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

// --------------------------------------------------------------------------- //
// Strict JSON parser
// --------------------------------------------------------------------------- //

const NUMBER_RE = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/;

export function parseJson(text) {
  let index = 0;
  const length = text.length;

  function skipWhitespace() {
    while (index < length) {
      const ch = text[index];
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") index += 1;
      else break;
    }
  }

  function parseString() {
    index += 1; // opening quote
    let out = "";
    while (index < length) {
      const ch = text[index];
      if (ch === '"') {
        index += 1;
        if (hasLoneSurrogate(out)) fail("lone_surrogate", "string contains a lone surrogate");
        return out;
      }
      if (ch === "\\") {
        index += 1;
        if (index >= length) fail("invalid_json", "unterminated escape");
        const esc = text[index];
        index += 1;
        if (esc === '"') out += '"';
        else if (esc === "\\") out += "\\";
        else if (esc === "/") out += "/";
        else if (esc === "b") out += "\b";
        else if (esc === "f") out += "\f";
        else if (esc === "n") out += "\n";
        else if (esc === "r") out += "\r";
        else if (esc === "t") out += "\t";
        else if (esc === "u") {
          if (index + 4 > length) fail("invalid_json", "short unicode escape");
          const hex = text.slice(index, index + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("invalid_json", "bad unicode escape");
          out += String.fromCharCode(parseInt(hex, 16));
          index += 4;
        } else {
          fail("invalid_json", "unknown escape");
        }
      } else {
        const code = ch.charCodeAt(0);
        if (code < 0x20) fail("invalid_json", "unescaped control character");
        out += ch;
        index += 1;
      }
    }
    fail("invalid_json", "unterminated string");
  }

  function parseNumber() {
    const match = NUMBER_RE.exec(text.slice(index));
    if (!match) fail("invalid_json", "malformed number");
    const token = match[0];
    index += token.length;
    if (token.includes(".") || token.includes("e") || token.includes("E")) {
      fail("float_not_permitted", `floats are not permitted: ${token}`);
    }
    const value = BigInt(token);
    if (value < -MAX_SAFE || value > MAX_SAFE) {
      fail("integer_out_of_range", `integer outside +/-2**53-1: ${token}`);
    }
    return Number(value);
  }

  function parseArray() {
    index += 1; // [
    const out = [];
    skipWhitespace();
    if (index < length && text[index] === "]") {
      index += 1;
      return out;
    }
    while (true) {
      out.push(parseValue());
      skipWhitespace();
      if (index >= length) fail("invalid_json", "unterminated array");
      const ch = text[index];
      if (ch === ",") {
        index += 1;
        continue;
      }
      if (ch === "]") {
        index += 1;
        return out;
      }
      fail("invalid_json", "expected ',' or ']'");
    }
  }

  function parseObject() {
    index += 1; // {
    const out = Object.create(null);
    skipWhitespace();
    if (index < length && text[index] === "}") {
      index += 1;
      return out;
    }
    while (true) {
      skipWhitespace();
      if (index >= length || text[index] !== '"') fail("invalid_json", "expected object key");
      const key = parseString();
      if (hasOwn(out, key)) fail("duplicate_key", `duplicate object key ${JSON.stringify(key)}`);
      skipWhitespace();
      if (index >= length || text[index] !== ":") fail("invalid_json", "expected ':'");
      index += 1;
      out[key] = parseValue();
      skipWhitespace();
      if (index >= length) fail("invalid_json", "unterminated object");
      const ch = text[index];
      if (ch === ",") {
        index += 1;
        continue;
      }
      if (ch === "}") {
        index += 1;
        return out;
      }
      fail("invalid_json", "expected ',' or '}'");
    }
  }

  function parseValue() {
    skipWhitespace();
    if (index >= length) fail("invalid_json", "unexpected end of input");
    const ch = text[index];
    if (ch === "{") return parseObject();
    if (ch === "[") return parseArray();
    if (ch === '"') return parseString();
    if (ch === "t") {
      if (text.slice(index, index + 4) !== "true") fail("invalid_json", "bad literal");
      index += 4;
      return true;
    }
    if (ch === "f") {
      if (text.slice(index, index + 5) !== "false") fail("invalid_json", "bad literal");
      index += 5;
      return false;
    }
    if (ch === "n") {
      if (text.slice(index, index + 4) !== "null") fail("invalid_json", "bad literal");
      index += 4;
      return null;
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) return parseNumber();
    fail("invalid_json", "unexpected character");
  }

  const value = parseValue();
  skipWhitespace();
  if (index !== length) fail("invalid_json", "trailing data after JSON value");
  return value;
}

export function parseRequestBuffer(buffer) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    fail("invalid_json", "input is not valid UTF-8");
  }
  return parseJson(text);
}

// --------------------------------------------------------------------------- //
// RFC 8785 (JCS) canonical JSON
// --------------------------------------------------------------------------- //

const JCS_ESCAPES = {
  '"': '\\"',
  "\\": "\\\\",
  "\b": "\\b",
  "\f": "\\f",
  "\n": "\\n",
  "\r": "\\r",
  "\t": "\\t",
};

export function jcsString(value) {
  if (hasLoneSurrogate(value)) fail("lone_surrogate", "string contains a lone surrogate");
  let out = '"';
  for (const ch of value) {
    if (hasOwn(JCS_ESCAPES, ch)) out += JCS_ESCAPES[ch];
    else if (ch.codePointAt(0) < 0x20) {
      out += "\\u" + ch.codePointAt(0).toString(16).padStart(4, "0");
    } else out += ch;
  }
  return out + '"';
}

export function jcs(value) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) fail("float_not_permitted", "non-integer in canonical JSON");
    return String(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === "string") return jcsString(value);
  if (Array.isArray(value)) return "[" + value.map(jcs).join(",") + "]";
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    return "{" + keys.map((key) => jcsString(key) + ":" + jcs(value[key])).join(",") + "}";
  }
  fail("invalid_request", `unsupported value type ${typeof value}`);
}

// --------------------------------------------------------------------------- //
// BLAKE2b-256 (RFC 7693), 64-bit words via BigInt, unkeyed, 32-byte digest
// --------------------------------------------------------------------------- //

const MASK64 = (1n << 64n) - 1n;
const BLAKE2B_IV = [
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

function rotr64(value, bits) {
  const n = BigInt(bits);
  return ((value >> n) | (value << (64n - n))) & MASK64;
}

function blake2bG(v, a, b, c, d, x, y) {
  v[a] = (v[a] + v[b] + x) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 32);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 24);
  v[a] = (v[a] + v[b] + y) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 16);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 63);
}

function blake2bCompress(h, block, counter, last) {
  const m = new Array(16);
  for (let i = 0; i < 16; i += 1) {
    let word = 0n;
    for (let j = 7; j >= 0; j -= 1) {
      word = (word << 8n) | BigInt(block[i * 8 + j]);
    }
    m[i] = word;
  }
  const v = new Array(16);
  for (let i = 0; i < 8; i += 1) v[i] = h[i];
  for (let i = 0; i < 8; i += 1) v[8 + i] = BLAKE2B_IV[i];
  v[12] = (v[12] ^ (counter & MASK64)) & MASK64;
  v[13] = (v[13] ^ ((counter >> 64n) & MASK64)) & MASK64;
  if (last) v[14] = (v[14] ^ MASK64) & MASK64;
  for (let round = 0; round < 12; round += 1) {
    const s = SIGMA[round % 10];
    blake2bG(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    blake2bG(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    blake2bG(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    blake2bG(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    blake2bG(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    blake2bG(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    blake2bG(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    blake2bG(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i += 1) h[i] = (h[i] ^ v[i] ^ v[i + 8]) & MASK64;
}

export function blake2b256(data) {
  const h = BLAKE2B_IV.slice();
  h[0] = (h[0] ^ 0x01010020n) & MASK64; // unkeyed, 32-byte output
  let offset = 0;
  let counter = 0n;
  while (data.length - offset > 128) {
    const block = data.subarray(offset, offset + 128);
    counter += 128n;
    blake2bCompress(h, block, counter, false);
    offset += 128;
  }
  const lastBlock = new Uint8Array(128);
  const remaining = data.length - offset;
  lastBlock.set(data.subarray(offset, offset + remaining));
  counter += BigInt(remaining);
  blake2bCompress(h, lastBlock, counter, true);
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i += 1) out.writeBigUInt64LE(h[i], i * 8);
  return out;
}

export function blake2bHex(data) {
  return blake2b256(data).toString("hex");
}

export function jcsBytes(value) {
  return Buffer.from(jcs(value), "utf8");
}
