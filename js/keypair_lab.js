// =============================================================================
// Field532 Asymmetric Keypair, Signing & Encrypted Card Lab Engine
// 100% Air-Gapped Offline (Pure JS + Native WebCrypto crypto.subtle)
// NDEF External Type: TNF=0x04, Type="field532:crypto"
// =============================================================================

import { concatBytes, fmtHex, fmtHexCompact, parseHex } from './constants.js';
import { sha256Bytes } from './crypto_extra.js';

export const F532_CRYPTO_NDEF_TYPE = 'field532:crypto';
export const F532_CRYPTO_VERSION = 0x01;

export const F532_CARD_TYPE_ID = {
  private_key: 0x01,
  public_key: 0x02,
  encrypted_data: 0x03, // Public -> Private (ECIES / RSA-OAEP)
  signed_data: 0x04,    // Private signs -> Public verifies
  key_sealed_data: 0x05, // Private encrypts + signs -> Public verifies + decodes
};

export const F532_CARD_TYPE_BY_ID = {
  0x01: 'private_key',
  0x02: 'public_key',
  0x03: 'encrypted_data',
  0x04: 'signed_data',
  0x05: 'key_sealed_data',
};

export const F532_CARD_TYPE_LABELS = {
  private_key: 'Private Key',
  public_key: 'Public Key',
  encrypted_data: 'Encrypted Data (Pub -> Priv)',
  signed_data: 'Signed Data',
  key_sealed_data: 'Key-Sealed Data (Priv -> Pub)',
};

export const F532_ALG_ID = {
  ed25519: 0x01,
  p256: 0x02,
  p384: 0x03,
  x25519: 0x04,
  rsa2048: 0x05,
  aes256gcm: 0x06,
};

export const F532_ALG_BY_ID = {
  0x01: 'ed25519',
  0x02: 'p256',
  0x03: 'p384',
  0x04: 'x25519',
  0x05: 'rsa2048',
  0x06: 'aes256gcm',
};

export const F532_ALG_LABELS = {
  ed25519: 'Ed25519',
  p256: 'ECDSA/ECDH P-256',
  p384: 'ECDSA/ECDH P-384',
  x25519: 'X25519',
  rsa2048: 'RSA-2048',
  aes256gcm: 'AES-256-GCM',
};

export const F532_FLAGS = {
  PWD_PROTECTED: 0x01,
  HAS_META: 0x02,
  HAS_PUBKEY: 0x04,
};

const _kpTextEnc = new TextEncoder();
const _kpTextDec = new TextDecoder();

function getSubtle() {
  if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
    return globalThis.crypto.subtle;
  }
  throw new Error('WebCrypto (crypto.subtle) is unavailable in this runtime context');
}

function getRandomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function b64Encode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64Decode(str) {
  const clean = str.replace(/\s+/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64UrlEncode(bytes) {
  return b64Encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64UrlDecode(str) {
  let s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return b64Decode(s);
}

function u16be(n) {
  return new Uint8Array([(n >>> 8) & 0xFF, n & 0xFF]);
}

function readU16be(bytes, off) {
  return ((bytes[off] << 8) | bytes[off + 1]) >>> 0;
}

function u32be(n) {
  return new Uint8Array([(n >>> 24) & 0xFF, (n >>> 16) & 0xFF, (n >>> 8) & 0xFF, n & 0xFF]);
}

function readU32be(bytes, off) {
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function computeKeyId(publicBytes) {
  const digest = sha256Bytes(publicBytes || new Uint8Array(0));
  return digest.slice(0, 8);
}

export function computeKeyIdHex(publicBytes) {
  return fmtHexCompact(computeKeyId(publicBytes));
}

// =============================================================================
// 1. BINARY NDEF PAYLOAD CODEC (field532:crypto)
// =============================================================================
// Layout:
//   [0]     version (0x01)
//   [1]     card_type (1..5)
//   [2]     alg (1..6)
//   [3]     flags (bit0=pwd, bit1=meta, bit2=hasPub)
//   [4..11] key_id (8 bytes)
//   [12..13] meta_len (uint16 BE)
//   [14..15] data_len (uint16 BE)
//   [16..16+meta_len-1] UTF-8 label/comment
//   [16+meta_len..]     variable binary body

export function encodeF532CryptoPayload({
  cardType = 'encrypted_data',
  alg = 'ed25519',
  flags = 0,
  passwordProtected = false,
  keyIdHex = '',
  label = '',
  data = new Uint8Array(0),
} = {}) {
  const cardTypeId = typeof cardType === 'number'
    ? (cardType & 0xFF)
    : (F532_CARD_TYPE_ID[cardType] ?? 0x03);
  const algId = typeof alg === 'number'
    ? (alg & 0xFF)
    : (F532_ALG_ID[alg] ?? 0x01);

  const metaBytes = label ? _kpTextEnc.encode(String(label).slice(0, 255)) : new Uint8Array(0);
  const bodyBytes = data instanceof Uint8Array
    ? data
    : (typeof data === 'string' ? parseHex(data) : new Uint8Array(0));

  let f = flags & 0xFF;
  if (passwordProtected) f |= F532_FLAGS.PWD_PROTECTED;
  if (metaBytes.length > 0) f |= F532_FLAGS.HAS_META;

  const kidRaw = keyIdHex ? parseHex(keyIdHex) : new Uint8Array(8);
  const kid = new Uint8Array(8);
  kid.set(kidRaw.slice(0, 8), 0);

  const header = new Uint8Array(16);
  header[0] = F532_CRYPTO_VERSION;
  header[1] = cardTypeId;
  header[2] = algId;
  header[3] = f;
  header.set(kid, 4);
  header.set(u16be(metaBytes.length), 12);
  header.set(u16be(bodyBytes.length), 14);

  return concatBytes(header, metaBytes, bodyBytes);
}

export function decodeF532CryptoPayload(bytes) {
  if (!bytes || bytes.length < 16) {
    throw new Error('Invalid field532:crypto record (payload shorter than 16-byte header)');
  }
  const version = bytes[0];
  const cardTypeId = bytes[1];
  const algId = bytes[2];
  const flags = bytes[3];
  const keyIdBytes = bytes.slice(4, 12);
  const keyIdHex = fmtHexCompact(keyIdBytes);
  const metaLen = readU16be(bytes, 12);
  const dataLen = readU16be(bytes, 14);

  if (16 + metaLen > bytes.length) {
    throw new Error('Malformed field532:crypto record (meta_len exceeds payload)');
  }
  const label = metaLen > 0 ? _kpTextDec.decode(bytes.slice(16, 16 + metaLen)) : '';
  const dataStart = 16 + metaLen;
  const dataEnd = Math.min(bytes.length, dataStart + dataLen);
  const data = bytes.slice(dataStart, dataEnd);

  const cardType = F532_CARD_TYPE_BY_ID[cardTypeId] || `unknown_0x${cardTypeId.toString(16)}`;
  const alg = F532_ALG_BY_ID[algId] || `unknown_0x${algId.toString(16)}`;

  return {
    version,
    cardTypeId,
    cardType,
    cardTypeLabel: F532_CARD_TYPE_LABELS[cardType] || cardType,
    algId,
    alg,
    algLabel: F532_ALG_LABELS[alg] || alg,
    flags,
    passwordProtected: Boolean(flags & F532_FLAGS.PWD_PROTECTED),
    hasPublicKey: Boolean(flags & F532_FLAGS.HAS_PUBKEY),
    keyIdBytes,
    keyIdHex,
    label,
    data,
    dataHex: fmtHex(data),
    dataLen: data.length,
  };
}

// =============================================================================
// 2. ASN.1 DER HELPERS & PEM / OPENSSH / JWK / RAW KEY PARSERS
// =============================================================================

function derLen(n) {
  if (n < 0x80) return new Uint8Array([n]);
  if (n < 0x100) return new Uint8Array([0x81, n]);
  return new Uint8Array([0x82, (n >>> 8) & 0xFF, n & 0xFF]);
}

function derWrap(tag, content) {
  return concatBytes(new Uint8Array([tag]), derLen(content.length), content);
}

function derInt(bytes) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  let trimmed = bytes.slice(i);
  if (trimmed[0] & 0x80) trimmed = concatBytes(new Uint8Array([0x00]), trimmed);
  return derWrap(0x02, trimmed);
}

function readDerNode(bytes, offset = 0) {
  if (offset >= bytes.length) throw new Error('Unexpected end of ASN.1 DER');
  const tag = bytes[offset++];
  let len = bytes[offset++];
  if (len & 0x80) {
    const count = len & 0x7F;
    len = 0;
    for (let i = 0; i < count; i++) len = (len << 8) | bytes[offset++];
  }
  const value = bytes.slice(offset, offset + len);
  return { tag, value, nextOffset: offset + len };
}

function parseDerChildren(seqBytes) {
  const out = [];
  let off = 0;
  while (off < seqBytes.length) {
    const node = readDerNode(seqBytes, off);
    out.push(node);
    off = node.nextOffset;
  }
  return out;
}

function decodeOid(bytes) {
  if (!bytes.length) return '';
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let v = 0;
  for (let i = 1; i < bytes.length; i++) {
    v = (v << 7) | (bytes[i] & 0x7F);
    if (!(bytes[i] & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

// ASN.1 DER prefixes for Ed25519 and X25519 SPKI & PKCS#8
const ED25519_SPKI_PREFIX = parseHex('302A300506032B6570032100');
const ED25519_PKCS8_PREFIX = parseHex('302E020100300506032B657004220420');
const X25519_SPKI_PREFIX = parseHex('302A300506032B656E032100');
const X25519_PKCS8_PREFIX = parseHex('302E020100300506032B656E04220420');
const P256_SPKI_PREFIX = parseHex('3059301306072A8648CE3D020106082A8648CE3D030107034200');
const P384_SPKI_PREFIX = parseHex('3076301006072A8648CE3D020106052B81040022036200');
const RSA_ALG_ID_DER = parseHex('300D06092A864886F70D0101010500');

function toPem(label, derBytes) {
  const b64 = b64Encode(derBytes);
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

function sshString(bytes) {
  return concatBytes(u32be(bytes.length), bytes);
}

function readSshString(bytes, off) {
  if (off + 4 > bytes.length) throw new Error('Truncated SSH wire buffer');
  const len = readU32be(bytes, off);
  const start = off + 4;
  if (start + len > bytes.length) throw new Error('Truncated SSH string payload');
  return { value: bytes.slice(start, start + len), next: start + len };
}

export function formatPublicKeySsh(alg, publicBytes, label = '') {
  const suffix = label ? ` ${label}` : '';
  if (alg === 'ed25519') {
    const blob = concatBytes(sshString(_kpTextEnc.encode('ssh-ed25519')), sshString(publicBytes));
    return `ssh-ed25519 ${b64Encode(blob)}${suffix}`;
  }
  if (alg === 'p256') {
    const blob = concatBytes(
      sshString(_kpTextEnc.encode('ecdsa-sha2-nistp256')),
      sshString(_kpTextEnc.encode('nistp256')),
      sshString(publicBytes),
    );
    return `ecdsa-sha2-nistp256 ${b64Encode(blob)}${suffix}`;
  }
  if (alg === 'p384') {
    const blob = concatBytes(
      sshString(_kpTextEnc.encode('ecdsa-sha2-nistp384')),
      sshString(_kpTextEnc.encode('nistp384')),
      sshString(publicBytes),
    );
    return `ecdsa-sha2-nistp384 ${b64Encode(blob)}${suffix}`;
  }
  if (alg === 'x25519') {
    return toPem('PUBLIC KEY', concatBytes(X25519_SPKI_PREFIX, publicBytes));
  }
  if (alg === 'rsa2048') {
    return toPem('PUBLIC KEY', publicBytes);
  }
  return fmtHex(publicBytes);
}

export function formatPublicKeyPem(alg, publicBytes) {
  if (alg === 'ed25519') return toPem('PUBLIC KEY', concatBytes(ED25519_SPKI_PREFIX, publicBytes));
  if (alg === 'x25519') return toPem('PUBLIC KEY', concatBytes(X25519_SPKI_PREFIX, publicBytes));
  if (alg === 'p256') return toPem('PUBLIC KEY', concatBytes(P256_SPKI_PREFIX, publicBytes));
  if (alg === 'p384') return toPem('PUBLIC KEY', concatBytes(P384_SPKI_PREFIX, publicBytes));
  if (alg === 'rsa2048') return toPem('PUBLIC KEY', publicBytes);
  return fmtHex(publicBytes);
}

// =============================================================================
// 3. ED25519 <-> X25519 BIRATIONAL MAP (RFC 7748, Pure BigInt)
// Enables a single ssh-ed25519 keypair to support BOTH signing AND Pub->Priv ECIES!
// =============================================================================

const P25519 = (1n << 255n) - 19n;

function modP(a) {
  const r = a % P25519;
  return r >= 0n ? r : r + P25519;
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function bytesToBigIntLE(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

function bigIntToBytesLE(v, len = 32) {
  const out = new Uint8Array(len);
  let cur = v;
  for (let i = 0; i < len; i++) {
    out[i] = Number(cur & 0xFFn);
    cur >>= 8n;
  }
  return out;
}

export function ed25519PubToX25519Pub(edPub32) {
  if (!edPub32 || edPub32.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  const copy = new Uint8Array(edPub32);
  copy[31] &= 0x7F; // clear sign bit to get y
  const y = bytesToBigIntLE(copy);
  const num = modP(1n + y);
  const den = modP(1n - y);
  const invDen = modPow(den, P25519 - 2n, P25519);
  const u = modP(num * invDen);
  return bigIntToBytesLE(u, 32);
}

export async function ed25519PrivToX25519Priv(edSeed32) {
  if (!edSeed32 || edSeed32.length !== 32) throw new Error('Ed25519 private seed must be 32 bytes');
  const subtle = getSubtle();
  const h = new Uint8Array(await subtle.digest('SHA-512', edSeed32));
  const scalar = h.slice(0, 32);
  scalar[0] &= 248;
  scalar[31] &= 127;
  scalar[31] |= 64;
  return scalar;
}

// =============================================================================
// 4. WEBCRYPTO IMPORT / EXPORT HELPERS
// =============================================================================

async function importEcPrivateFromRaw(alg, privScalar, pubUncompressed, usage) {
  const subtle = getSubtle();
  const crv = alg === 'p256' ? 'P-256' : 'P-384';
  const coordLen = alg === 'p256' ? 32 : 48;
  const x = pubUncompressed.slice(1, 1 + coordLen);
  const y = pubUncompressed.slice(1 + coordLen, 1 + 2 * coordLen);
  const jwk = {
    kty: 'EC',
    crv,
    x: b64UrlEncode(x),
    y: b64UrlEncode(y),
    d: b64UrlEncode(privScalar),
    ext: true,
  };
  const keyAlg = usage === 'deriveBits'
    ? { name: 'ECDH', namedCurve: crv }
    : { name: 'ECDSA', namedCurve: crv };
  return subtle.importKey('jwk', jwk, keyAlg, true, [usage]);
}

async function derivePublicFromPrivate(alg, privateBytes) {
  const subtle = getSubtle();
  if (alg === 'ed25519') {
    const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, privateBytes);
    const privKey = await subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
    const jwk = await subtle.exportKey('jwk', privKey);
    return b64UrlDecode(jwk.x);
  }
  if (alg === 'x25519') {
    const pkcs8 = concatBytes(X25519_PKCS8_PREFIX, privateBytes);
    const privKey = await subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, true, ['deriveBits']);
    const jwk = await subtle.exportKey('jwk', privKey);
    return b64UrlDecode(jwk.x);
  }
  if (alg === 'rsa2048') {
    const privKey = await subtle.importKey('pkcs8', privateBytes, { name: 'RSA-PSS', hash: 'SHA-256' }, true, ['sign']);
    const jwk = await subtle.exportKey('jwk', privKey);
    const pubJwk = { kty: 'RSA', n: jwk.n, e: jwk.e, ext: true };
    const pubKey = await subtle.importKey('jwk', pubJwk, { name: 'RSA-PSS', hash: 'SHA-256' }, true, ['verify']);
    return new Uint8Array(await subtle.exportKey('spki', pubKey));
  }
  throw new Error(`Cannot derive public key for algorithm ${alg} without public point`);
}

// =============================================================================
// 5. AUTO-RECOGNIZING KEY PARSER (OpenSSH, PEM PKCS#8/SPKI/SEC1/PKCS#1, JWK, Hex)
// =============================================================================

async function parseOpenSshPrivateKey(derBytes) {
  const magic = 'openssh-key-v1\0';
  const magicGot = _kpTextDec.decode(derBytes.slice(0, magic.length));
  if (magicGot !== magic) throw new Error('Invalid OpenSSH private key magic');
  let off = magic.length;
  const cipher = readSshString(derBytes, off); off = cipher.next;
  const kdf = readSshString(derBytes, off); off = kdf.next;
  const kdfOpts = readSshString(derBytes, off); off = kdfOpts.next;
  const numKeys = readU32be(derBytes, off); off += 4;
  if (numKeys < 1) throw new Error('OpenSSH private key contains 0 keys');
  const cipherName = _kpTextDec.decode(cipher.value);
  if (cipherName !== 'none') {
    throw new Error(`OpenSSH private key is passphrase-encrypted (${cipherName}). Decrypt locally first (or generate an unencrypted key) and use Field532's Private Key Card password to protect the NFC tag.`);
  }
  const pubBlob = readSshString(derBytes, off); off = pubBlob.next;
  const privBlob = readSshString(derBytes, off);

  const p = privBlob.value;
  let poff = 0;
  const check1 = readU32be(p, poff); poff += 4;
  const check2 = readU32be(p, poff); poff += 4;
  if (check1 !== check2) throw new Error('OpenSSH private key checkint mismatch');

  const kt = readSshString(p, poff); poff = kt.next;
  const keyType = _kpTextDec.decode(kt.value);

  if (keyType === 'ssh-ed25519') {
    const pub = readSshString(p, poff); poff = pub.next;
    const priv64 = readSshString(p, poff); poff = priv64.next;
    const comment = readSshString(p, poff);
    const seed32 = priv64.value.slice(0, 32);
    const pub32 = pub.value.slice(0, 32);
    return {
      role: 'private',
      format: 'OpenSSH Private Key (ssh-ed25519)',
      alg: 'ed25519',
      algLabel: F532_ALG_LABELS.ed25519,
      privateBytes: seed32,
      publicBytes: pub32,
      keyIdHex: computeKeyIdHex(pub32),
      label: _kpTextDec.decode(comment.value),
    };
  }
  if (keyType === 'ecdsa-sha2-nistp256' || keyType === 'ecdsa-sha2-nistp384') {
    const alg = keyType.endsWith('256') ? 'p256' : 'p384';
    const coordLen = alg === 'p256' ? 32 : 48;
    const curve = readSshString(p, poff); poff = curve.next;
    const q = readSshString(p, poff); poff = q.next;
    const dRaw = readSshString(p, poff); poff = dRaw.next;
    const comment = readSshString(p, poff);
    // Strip leading 0x00 sign byte on mpint and left-pad to coordLen
    let d = dRaw.value;
    while (d.length > coordLen && d[0] === 0) d = d.slice(1);
    const dFixed = new Uint8Array(coordLen);
    dFixed.set(d, coordLen - d.length);
    return {
      role: 'private',
      format: `OpenSSH Private Key (${keyType})`,
      alg,
      algLabel: F532_ALG_LABELS[alg],
      privateBytes: dFixed,
      publicBytes: q.value,
      keyIdHex: computeKeyIdHex(q.value),
      label: _kpTextDec.decode(comment.value),
    };
  }
  if (keyType === 'ssh-rsa') {
    const n = readSshString(p, poff); poff = n.next;
    const e = readSshString(p, poff); poff = e.next;
    const d = readSshString(p, poff); poff = d.next;
    const iqmp = readSshString(p, poff); poff = iqmp.next;
    const prime1 = readSshString(p, poff); poff = prime1.next;
    const prime2 = readSshString(p, poff); poff = prime2.next;
    const comment = readSshString(p, poff);
    // Compute dp = d mod (p-1), dq = d mod (q-1) via BigInt
    const toBI = (b) => BigInt('0x' + (fmtHexCompact(b) || '0'));
    const fromBI = (v) => {
      let h = v.toString(16);
      if (h.length % 2) h = '0' + h;
      return parseHex(h);
    };
    const dBI = toBI(d.value);
    const pBI = toBI(prime1.value);
    const qBI = toBI(prime2.value);
    const dp = fromBI(dBI % (pBI - 1n));
    const dq = fromBI(dBI % (qBI - 1n));
    const pkcs1 = derWrap(0x30, concatBytes(
      derInt(new Uint8Array([0])),
      derInt(n.value),
      derInt(e.value),
      derInt(d.value),
      derInt(prime1.value),
      derInt(prime2.value),
      derInt(dp),
      derInt(dq),
      derInt(iqmp.value),
    ));
    const pkcs8 = derWrap(0x30, concatBytes(
      derInt(new Uint8Array([0])),
      RSA_ALG_ID_DER,
      derWrap(0x04, pkcs1),
    ));
    const pubSpki = await derivePublicFromPrivate('rsa2048', pkcs8);
    return {
      role: 'private',
      format: 'OpenSSH Private Key (ssh-rsa)',
      alg: 'rsa2048',
      algLabel: F532_ALG_LABELS.rsa2048,
      privateBytes: pkcs8,
      publicBytes: pubSpki,
      keyIdHex: computeKeyIdHex(pubSpki),
      label: _kpTextDec.decode(comment.value),
    };
  }
  throw new Error(`Unsupported OpenSSH key type: ${keyType}`);
}

async function parseOpenSshPublicKey(line) {
  const parts = line.trim().split(/\s+/);
  if (parts.length < 2) throw new Error('Invalid OpenSSH public key line');
  const [keyType, b64, ...rest] = parts;
  const label = rest.join(' ').trim();
  const blob = b64Decode(b64);
  let off = 0;
  const kt = readSshString(blob, off); off = kt.next;
  const innerType = _kpTextDec.decode(kt.value);

  if (innerType === 'ssh-ed25519') {
    const pub = readSshString(blob, off);
    return {
      role: 'public',
      format: 'OpenSSH Public Key (ssh-ed25519)',
      alg: 'ed25519',
      algLabel: F532_ALG_LABELS.ed25519,
      publicBytes: pub.value,
      keyIdHex: computeKeyIdHex(pub.value),
      label,
    };
  }
  if (innerType === 'ecdsa-sha2-nistp256' || innerType === 'ecdsa-sha2-nistp384') {
    const alg = innerType.endsWith('256') ? 'p256' : 'p384';
    const curve = readSshString(blob, off); off = curve.next;
    const q = readSshString(blob, off);
    return {
      role: 'public',
      format: `OpenSSH Public Key (${innerType})`,
      alg,
      algLabel: F532_ALG_LABELS[alg],
      publicBytes: q.value,
      keyIdHex: computeKeyIdHex(q.value),
      label,
    };
  }
  if (innerType === 'ssh-rsa') {
    const e = readSshString(blob, off); off = e.next;
    const n = readSshString(blob, off);
    const pkcs1 = derWrap(0x30, concatBytes(derInt(n.value), derInt(e.value)));
    const spki = derWrap(0x30, concatBytes(
      RSA_ALG_ID_DER,
      derWrap(0x03, concatBytes(new Uint8Array([0x00]), pkcs1)),
    ));
    return {
      role: 'public',
      format: 'OpenSSH Public Key (ssh-rsa)',
      alg: 'rsa2048',
      algLabel: F532_ALG_LABELS.rsa2048,
      publicBytes: spki,
      keyIdHex: computeKeyIdHex(spki),
      label,
    };
  }
  throw new Error(`Unsupported OpenSSH public key type: ${keyType}`);
}

async function parsePemKey(text) {
  const m = text.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/);
  if (!m) throw new Error('Invalid PEM block');
  const blockType = m[1].trim();
  const der = b64Decode(m[2]);

  if (blockType === 'OPENSSH PRIVATE KEY') {
    return parseOpenSshPrivateKey(der);
  }
  if (blockType === 'ENCRYPTED PRIVATE KEY') {
    throw new Error('PKCS#8 ENCRYPTED PRIVATE KEY is not supported directly; decrypt locally first and protect the NFC card with Field532 card password.');
  }
  if (blockType === 'PUBLIC KEY') {
    const seq = readDerNode(der, 0);
    const children = parseDerChildren(seq.value);
    const algChildren = parseDerChildren(children[0].value);
    const oid = decodeOid(algChildren[0].value);
    const bitStr = children[1].value;
    const rawPub = bitStr.slice(1); // skip unused-bits byte
    if (oid === '1.3.101.112') {
      return { role: 'public', format: 'PEM SPKI (Ed25519)', alg: 'ed25519', algLabel: F532_ALG_LABELS.ed25519, publicBytes: rawPub, keyIdHex: computeKeyIdHex(rawPub), label: '' };
    }
    if (oid === '1.3.101.110') {
      return { role: 'public', format: 'PEM SPKI (X25519)', alg: 'x25519', algLabel: F532_ALG_LABELS.x25519, publicBytes: rawPub, keyIdHex: computeKeyIdHex(rawPub), label: '' };
    }
    if (oid === '1.2.840.10045.2.1' && algChildren.length > 1) {
      const curveOid = decodeOid(algChildren[1].value);
      const alg = curveOid === '1.2.840.10045.3.1.7' ? 'p256' : (curveOid === '1.3.132.0.34' ? 'p384' : null);
      if (!alg) throw new Error(`Unsupported EC curve OID: ${curveOid}`);
      return { role: 'public', format: `PEM SPKI (${F532_ALG_LABELS[alg]})`, alg, algLabel: F532_ALG_LABELS[alg], publicBytes: rawPub, keyIdHex: computeKeyIdHex(rawPub), label: '' };
    }
    if (oid === '1.2.840.113549.1.1.1') {
      return { role: 'public', format: 'PEM SPKI (RSA)', alg: 'rsa2048', algLabel: F532_ALG_LABELS.rsa2048, publicBytes: der, keyIdHex: computeKeyIdHex(der), label: '' };
    }
    throw new Error(`Unsupported PEM PUBLIC KEY OID: ${oid}`);
  }
  if (blockType === 'RSA PUBLIC KEY') {
    const spki = derWrap(0x30, concatBytes(RSA_ALG_ID_DER, derWrap(0x03, concatBytes(new Uint8Array([0x00]), der))));
    return { role: 'public', format: 'PEM PKCS#1 (RSA Public)', alg: 'rsa2048', algLabel: F532_ALG_LABELS.rsa2048, publicBytes: spki, keyIdHex: computeKeyIdHex(spki), label: '' };
  }
  if (blockType === 'PRIVATE KEY') {
    const seq = readDerNode(der, 0);
    const children = parseDerChildren(seq.value);
    const algChildren = parseDerChildren(children[1].value);
    const oid = decodeOid(algChildren[0].value);
    const privOctet = children[2].value;

    if (oid === '1.3.101.112') {
      const inner = readDerNode(privOctet, 0);
      const seed32 = inner.value;
      const pub32 = await derivePublicFromPrivate('ed25519', seed32);
      return { role: 'private', format: 'PEM PKCS#8 (Ed25519)', alg: 'ed25519', algLabel: F532_ALG_LABELS.ed25519, privateBytes: seed32, publicBytes: pub32, keyIdHex: computeKeyIdHex(pub32), label: '' };
    }
    if (oid === '1.3.101.110') {
      const inner = readDerNode(privOctet, 0);
      const scalar32 = inner.value;
      const pub32 = await derivePublicFromPrivate('x25519', scalar32);
      return { role: 'private', format: 'PEM PKCS#8 (X25519)', alg: 'x25519', algLabel: F532_ALG_LABELS.x25519, privateBytes: scalar32, publicBytes: pub32, keyIdHex: computeKeyIdHex(pub32), label: '' };
    }
    if (oid === '1.2.840.10045.2.1' && algChildren.length > 1) {
      const curveOid = decodeOid(algChildren[1].value);
      const alg = curveOid === '1.2.840.10045.3.1.7' ? 'p256' : (curveOid === '1.3.132.0.34' ? 'p384' : null);
      if (!alg) throw new Error(`Unsupported EC curve OID: ${curveOid}`);
      const crv = alg === 'p256' ? 'P-256' : 'P-384';
      const subtle = getSubtle();
      const privKey = await subtle.importKey('pkcs8', der, { name: 'ECDSA', namedCurve: crv }, true, ['sign']);
      const jwk = await subtle.exportKey('jwk', privKey);
      const d = b64UrlDecode(jwk.d);
      const pub = concatBytes(new Uint8Array([0x04]), b64UrlDecode(jwk.x), b64UrlDecode(jwk.y));
      return { role: 'private', format: `PEM PKCS#8 (${F532_ALG_LABELS[alg]})`, alg, algLabel: F532_ALG_LABELS[alg], privateBytes: d, publicBytes: pub, keyIdHex: computeKeyIdHex(pub), label: '' };
    }
    if (oid === '1.2.840.113549.1.1.1') {
      const pubSpki = await derivePublicFromPrivate('rsa2048', der);
      return { role: 'private', format: 'PEM PKCS#8 (RSA)', alg: 'rsa2048', algLabel: F532_ALG_LABELS.rsa2048, privateBytes: der, publicBytes: pubSpki, keyIdHex: computeKeyIdHex(pubSpki), label: '' };
    }
    throw new Error(`Unsupported PEM PRIVATE KEY OID: ${oid}`);
  }
  if (blockType === 'EC PRIVATE KEY') {
    const seq = readDerNode(der, 0);
    const ch = parseDerChildren(seq.value);
    const d = ch[1].value;
    let alg = d.length <= 32 ? 'p256' : 'p384';
    let pub = null;
    for (const c of ch.slice(2)) {
      if (c.tag === 0xA0) {
        const oidNode = readDerNode(c.value, 0);
        const oid = decodeOid(oidNode.value);
        if (oid === '1.2.840.10045.3.1.7') alg = 'p256';
        else if (oid === '1.3.132.0.34') alg = 'p384';
      } else if (c.tag === 0xA1) {
        const bs = readDerNode(c.value, 0);
        pub = bs.value.slice(1);
      }
    }
    if (!pub) throw new Error('SEC1 EC PRIVATE KEY missing embedded public key ([1] BIT STRING)');
    const coordLen = alg === 'p256' ? 32 : 48;
    const dFixed = new Uint8Array(coordLen);
    dFixed.set(d.slice(-coordLen), coordLen - Math.min(d.length, coordLen));
    return { role: 'private', format: `PEM SEC1 (${F532_ALG_LABELS[alg]})`, alg, algLabel: F532_ALG_LABELS[alg], privateBytes: dFixed, publicBytes: pub, keyIdHex: computeKeyIdHex(pub), label: '' };
  }
  if (blockType === 'RSA PRIVATE KEY') {
    const pkcs8 = derWrap(0x30, concatBytes(derInt(new Uint8Array([0])), RSA_ALG_ID_DER, derWrap(0x04, der)));
    const pubSpki = await derivePublicFromPrivate('rsa2048', pkcs8);
    return { role: 'private', format: 'PEM PKCS#1 (RSA Private)', alg: 'rsa2048', algLabel: F532_ALG_LABELS.rsa2048, privateBytes: pkcs8, publicBytes: pubSpki, keyIdHex: computeKeyIdHex(pubSpki), label: '' };
  }
  throw new Error(`Unsupported PEM block type: ${blockType}`);
}

async function parseJwkKey(jwk) {
  const isPriv = Boolean(jwk.d);
  if (jwk.kty === 'OKP' && (jwk.crv === 'Ed25519' || jwk.crv === 'X25519')) {
    const alg = jwk.crv.toLowerCase();
    const pub = b64UrlDecode(jwk.x);
    const priv = isPriv ? b64UrlDecode(jwk.d) : null;
    return {
      role: isPriv ? 'private' : 'public',
      format: `JWK (${jwk.crv})`,
      alg,
      algLabel: F532_ALG_LABELS[alg],
      publicBytes: pub,
      ...(priv ? { privateBytes: priv } : {}),
      keyIdHex: computeKeyIdHex(pub),
      label: jwk.kid || '',
    };
  }
  if (jwk.kty === 'EC' && (jwk.crv === 'P-256' || jwk.crv === 'P-384')) {
    const alg = jwk.crv === 'P-256' ? 'p256' : 'p384';
    const pub = concatBytes(new Uint8Array([0x04]), b64UrlDecode(jwk.x), b64UrlDecode(jwk.y));
    const priv = isPriv ? b64UrlDecode(jwk.d) : null;
    return {
      role: isPriv ? 'private' : 'public',
      format: `JWK (${jwk.crv})`,
      alg,
      algLabel: F532_ALG_LABELS[alg],
      publicBytes: pub,
      ...(priv ? { privateBytes: priv } : {}),
      keyIdHex: computeKeyIdHex(pub),
      label: jwk.kid || '',
    };
  }
  if (jwk.kty === 'RSA') {
    const subtle = getSubtle();
    const pubJwk = { kty: 'RSA', n: jwk.n, e: jwk.e, ext: true };
    const pubKey = await subtle.importKey('jwk', pubJwk, { name: 'RSA-PSS', hash: 'SHA-256' }, true, ['verify']);
    const pubSpki = new Uint8Array(await subtle.exportKey('spki', pubKey));
    if (isPriv) {
      const privKey = await subtle.importKey('jwk', { ...jwk, ext: true }, { name: 'RSA-PSS', hash: 'SHA-256' }, true, ['sign']);
      const privPkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', privKey));
      return { role: 'private', format: 'JWK (RSA Private)', alg: 'rsa2048', algLabel: F532_ALG_LABELS.rsa2048, publicBytes: pubSpki, privateBytes: privPkcs8, keyIdHex: computeKeyIdHex(pubSpki), label: jwk.kid || '' };
    }
    return { role: 'public', format: 'JWK (RSA Public)', alg: 'rsa2048', algLabel: F532_ALG_LABELS.rsa2048, publicBytes: pubSpki, keyIdHex: computeKeyIdHex(pubSpki), label: jwk.kid || '' };
  }
  throw new Error(`Unsupported JWK key type: ${jwk.kty}/${jwk.crv || ''}`);
}

export async function parseAnyKey(input, { hintAlg = 'ed25519', hintRole = 'public' } = {}) {
  const text = String(input || '').trim();
  if (!text) throw new Error('Key input is empty');

  if (text.includes('-----BEGIN ')) {
    return parsePemKey(text);
  }
  if (/^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ssh-rsa)\s+/.test(text)) {
    return parseOpenSshPublicKey(text);
  }
  if (text.startsWith('{') && text.endsWith('}')) {
    const jwk = JSON.parse(text);
    return parseJwkKey(jwk);
  }
  // Raw hex fallback
  const hexClean = text.replace(/[\s:]+/g, '');
  if (/^[0-9a-fA-F]+$/.test(hexClean) && hexClean.length >= 64 && hexClean.length % 2 === 0) {
    const raw = parseHex(hexClean);
    if (raw.length === 32 && (hintAlg === 'ed25519' || hintAlg === 'x25519')) {
      if (hintRole === 'private') {
        const pub = await derivePublicFromPrivate(hintAlg, raw);
        return { role: 'private', format: `Raw Hex (${F532_ALG_LABELS[hintAlg]} Private)`, alg: hintAlg, algLabel: F532_ALG_LABELS[hintAlg], privateBytes: raw, publicBytes: pub, keyIdHex: computeKeyIdHex(pub), label: '' };
      }
      return { role: 'public', format: `Raw Hex (${F532_ALG_LABELS[hintAlg]} Public)`, alg: hintAlg, algLabel: F532_ALG_LABELS[hintAlg], publicBytes: raw, keyIdHex: computeKeyIdHex(raw), label: '' };
    }
    if (raw.length === 65 && raw[0] === 0x04) {
      return { role: 'public', format: 'Raw Hex (P-256 Uncompressed Public)', alg: 'p256', algLabel: F532_ALG_LABELS.p256, publicBytes: raw, keyIdHex: computeKeyIdHex(raw), label: '' };
    }
    if (raw.length === 97 && raw[0] === 0x04) {
      return { role: 'public', format: 'Raw Hex (P-384 Uncompressed Public)', alg: 'p384', algLabel: F532_ALG_LABELS.p384, publicBytes: raw, keyIdHex: computeKeyIdHex(raw), label: '' };
    }
  }
  throw new Error('Unrecognized key format. Supported: OpenSSH (ssh-ed25519, ecdsa-sha2-*, ssh-rsa, OPENSSH PRIVATE KEY), PEM (PKCS#8, SPKI, SEC1 EC, PKCS#1 RSA), JWK JSON, or raw hex.');
}

// =============================================================================
// 6. BUILT-IN KEYPAIR GENERATOR
// =============================================================================

export async function generateKeypair(alg = 'ed25519', label = '') {
  const subtle = getSubtle();
  if (alg === 'ed25519' || alg === 'x25519') {
    const name = alg === 'ed25519' ? 'Ed25519' : 'X25519';
    const usages = alg === 'ed25519' ? ['sign', 'verify'] : ['deriveBits'];
    const kp = await subtle.generateKey({ name }, true, usages);
    const jwk = await subtle.exportKey('jwk', kp.privateKey);
    const pub = b64UrlDecode(jwk.x);
    const priv = b64UrlDecode(jwk.d);
    const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
    return {
      alg,
      algLabel: F532_ALG_LABELS[alg],
      keyIdHex: computeKeyIdHex(pub),
      label,
      publicBytes: pub,
      privateBytes: priv,
      publicText: formatPublicKeySsh(alg, pub, label),
      privateText: toPem('PRIVATE KEY', pkcs8),
    };
  }
  if (alg === 'p256' || alg === 'p384') {
    const crv = alg === 'p256' ? 'P-256' : 'P-384';
    const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: crv }, true, ['sign', 'verify']);
    const jwk = await subtle.exportKey('jwk', kp.privateKey);
    const pub = concatBytes(new Uint8Array([0x04]), b64UrlDecode(jwk.x), b64UrlDecode(jwk.y));
    const priv = b64UrlDecode(jwk.d);
    const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
    return {
      alg,
      algLabel: F532_ALG_LABELS[alg],
      keyIdHex: computeKeyIdHex(pub),
      label,
      publicBytes: pub,
      privateBytes: priv,
      publicText: formatPublicKeySsh(alg, pub, label),
      privateText: toPem('PRIVATE KEY', pkcs8),
    };
  }
  if (alg === 'rsa2048') {
    const kp = await subtle.generateKey(
      { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    );
    const pubSpki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));
    const privPkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
    return {
      alg,
      algLabel: F532_ALG_LABELS.rsa2048,
      keyIdHex: computeKeyIdHex(pubSpki),
      label,
      publicBytes: pubSpki,
      privateBytes: privPkcs8,
      publicText: toPem('PUBLIC KEY', pubSpki),
      privateText: toPem('PRIVATE KEY', privPkcs8),
    };
  }
  throw new Error(`Unsupported keypair generation algorithm: ${alg}`);
}

// =============================================================================
// 7. PASSWORD WRAPPING (PBKDF2-HMAC-SHA256 + AES-256-GCM) & HKDF
// =============================================================================

async function derivePasswordAesKey(password, salt, usages) {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey('raw', _kpTextEnc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  );
}

async function hkdfAes256Key(ikm, salt, infoStr, usages) {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: _kpTextEnc.encode(infoStr) },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  );
}

// =============================================================================
// 8. SIGNING & VERIFICATION PRIMITIVES
// =============================================================================

async function signBytes(alg, privateBytes, publicBytes, dataBytes) {
  const subtle = getSubtle();
  if (alg === 'ed25519') {
    const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, privateBytes);
    const key = await subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
    return new Uint8Array(await subtle.sign({ name: 'Ed25519' }, key, dataBytes));
  }
  if (alg === 'p256' || alg === 'p384') {
    const hash = alg === 'p256' ? 'SHA-256' : 'SHA-384';
    const key = await importEcPrivateFromRaw(alg, privateBytes, publicBytes, 'sign');
    return new Uint8Array(await subtle.sign({ name: 'ECDSA', hash }, key, dataBytes));
  }
  if (alg === 'rsa2048') {
    const key = await subtle.importKey('pkcs8', privateBytes, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, key, dataBytes));
  }
  throw new Error(`Algorithm ${F532_ALG_LABELS[alg] || alg} does not support signing (use Ed25519, P-256, P-384, or RSA-2048)`);
}

async function verifyBytes(alg, publicBytes, sigBytes, dataBytes) {
  const subtle = getSubtle();
  if (alg === 'ed25519') {
    const spki = concatBytes(ED25519_SPKI_PREFIX, publicBytes);
    const key = await subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
    return subtle.verify({ name: 'Ed25519' }, key, sigBytes, dataBytes);
  }
  if (alg === 'p256' || alg === 'p384') {
    const crv = alg === 'p256' ? 'P-256' : 'P-384';
    const hash = alg === 'p256' ? 'SHA-256' : 'SHA-384';
    const key = await subtle.importKey('raw', publicBytes, { name: 'ECDSA', namedCurve: crv }, false, ['verify']);
    return subtle.verify({ name: 'ECDSA', hash }, key, sigBytes, dataBytes);
  }
  if (alg === 'rsa2048') {
    const key = await subtle.importKey('spki', publicBytes, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']);
    return subtle.verify({ name: 'RSA-PSS', saltLength: 32 }, key, sigBytes, dataBytes);
  }
  throw new Error(`Algorithm ${F532_ALG_LABELS[alg] || alg} does not support signature verification`);
}

// =============================================================================
// 9. HIGH-LEVEL FIELD532 CRYPTO CARD BUILDERS & READERS
// =============================================================================

function makeNdefCryptoRecord({ cardType, alg, flags, passwordProtected, keyIdHex, label, body }) {
  return {
    kind: 'f532_crypto',
    card_type: cardType,
    alg,
    flags: flags || 0,
    password_protected: Boolean(passwordProtected),
    key_id: keyIdHex,
    label: label || '',
    data_hex: fmtHex(body),
  };
}

export async function buildPrivateKeyCardRecord({ alg, publicBytes, privateBytes, label = '', password = '' }) {
  const keyIdHex = computeKeyIdHex(publicBytes);
  let privSection = privateBytes;
  let pwdFlag = false;
  if (password && password.length > 0) {
    const subtle = getSubtle();
    const salt = getRandomBytes(16);
    const iv = getRandomBytes(12);
    const wrapKey = await derivePasswordAesKey(password, salt, ['encrypt']);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, privateBytes));
    privSection = concatBytes(salt, iv, ct);
    pwdFlag = true;
  }
  const body = concatBytes(u16be(publicBytes.length), publicBytes, privSection);
  return makeNdefCryptoRecord({
    cardType: 'private_key',
    alg,
    flags: F532_FLAGS.HAS_PUBKEY | (pwdFlag ? F532_FLAGS.PWD_PROTECTED : 0),
    passwordProtected: pwdFlag,
    keyIdHex,
    label,
    body,
  });
}

function coerceCryptoBytes(val, fallbackHex = '') {
  if (val instanceof Uint8Array) return val;
  if (typeof val === 'string') return parseHex(val);
  if (Array.isArray(val)) return Uint8Array.from(val);
  if (val && typeof val === 'object') {
    const keys = Object.keys(val).filter((k) => /^\d+$/.test(k)).sort((a, b) => Number(a) - Number(b));
    if (keys.length) return Uint8Array.from(keys.map((k) => Number(val[k]) & 0xFF));
  }
  return fallbackHex ? parseHex(fallbackHex) : new Uint8Array(0);
}

export function rehydrateDecodedF532Crypto(decoded, rec = null) {
  if (!decoded || typeof decoded !== 'object') return decoded;
  const keyIdBytes = coerceCryptoBytes(decoded.keyIdBytes, decoded.keyIdHex || rec?.key_id || '');
  const data = coerceCryptoBytes(decoded.data, decoded.dataHex || rec?.data_hex || '');
  return {
    ...decoded,
    keyIdBytes,
    keyIdHex: decoded.keyIdHex || fmtHexCompact(keyIdBytes),
    data,
    dataHex: decoded.dataHex ?? fmtHex(data),
    dataLen: typeof decoded.dataLen === 'number' ? decoded.dataLen : data.length,
  };
}

export async function unlockPrivateKeyCardRecord(rawDecoded, password = '') {
  const decoded = rehydrateDecodedF532Crypto(rawDecoded);
  if (decoded.cardType !== 'private_key') throw new Error(`Expected private_key card, got ${decoded.cardType}`);
  const d = decoded.data;
  if (d.length < 4) throw new Error('Malformed Private Key card body');
  const pubLen = readU16be(d, 0);
  const publicBytes = d.slice(2, 2 + pubLen);
  const privSection = d.slice(2 + pubLen);

  if (decoded.passwordProtected) {
    if (!password) {
      const err = new Error('Private Key card is password-protected');
      err.code = 'PASSWORD_REQUIRED';
      throw err;
    }
    if (privSection.length < 16 + 12 + 16) throw new Error('Malformed encrypted private key payload');
    const salt = privSection.slice(0, 16);
    const iv = privSection.slice(16, 28);
    const ct = privSection.slice(28);
    try {
      const subtle = getSubtle();
      const wrapKey = await derivePasswordAesKey(password, salt, ['decrypt']);
      const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv }, wrapKey, ct));
      return {
        role: 'private',
        alg: decoded.alg,
        algLabel: decoded.algLabel,
        keyIdHex: decoded.keyIdHex,
        label: decoded.label,
        publicBytes,
        privateBytes: plain,
        passwordProtected: true,
      };
    } catch {
      const err = new Error('Incorrect Private Key card password');
      err.code = 'INVALID_PASSWORD';
      throw err;
    }
  }
  return {
    role: 'private',
    alg: decoded.alg,
    algLabel: decoded.algLabel,
    keyIdHex: decoded.keyIdHex,
    label: decoded.label,
    publicBytes,
    privateBytes: privSection,
    passwordProtected: false,
  };
}

export function buildPublicKeyCardRecord({ alg, publicBytes, label = '' }) {
  const keyIdHex = computeKeyIdHex(publicBytes);
  return makeNdefCryptoRecord({
    cardType: 'public_key',
    alg,
    flags: F532_FLAGS.HAS_PUBKEY,
    passwordProtected: false,
    keyIdHex,
    label,
    body: publicBytes,
  });
}

export function parsePublicKeyCardRecord(rawDecoded) {
  const decoded = rehydrateDecodedF532Crypto(rawDecoded);
  if (decoded.cardType !== 'public_key') throw new Error(`Expected public_key card, got ${decoded.cardType}`);
  return {
    role: 'public',
    alg: decoded.alg,
    algLabel: decoded.algLabel,
    keyIdHex: decoded.keyIdHex,
    label: decoded.label,
    publicBytes: decoded.data,
  };
}

export async function buildSignedDataCardRecord({ alg, publicBytes, privateBytes, message, label = '' }) {
  const keyIdHex = computeKeyIdHex(publicBytes);
  const msgBytes = message instanceof Uint8Array ? message : _kpTextEnc.encode(String(message || ''));
  const sig = await signBytes(alg, privateBytes, publicBytes, msgBytes);
  const body = concatBytes(u16be(sig.length), sig, msgBytes);
  return makeNdefCryptoRecord({
    cardType: 'signed_data',
    alg,
    flags: 0,
    passwordProtected: false,
    keyIdHex,
    label,
    body,
  });
}

export async function verifySignedDataCardRecord(rawDecoded, pubKeyObj) {
  const decoded = rehydrateDecodedF532Crypto(rawDecoded);
  if (decoded.cardType !== 'signed_data') throw new Error(`Expected signed_data card, got ${decoded.cardType}`);
  const d = decoded.data;
  if (d.length < 2) throw new Error('Malformed Signed Data card body');
  const sigLen = readU16be(d, 0);
  const sigBytes = d.slice(2, 2 + sigLen);
  const msgBytes = d.slice(2 + sigLen);
  const message = _kpTextDec.decode(msgBytes);
  const keyIdMatch = decoded.keyIdHex === pubKeyObj.keyIdHex;
  if (decoded.alg !== pubKeyObj.alg) {
    return { valid: false, keyIdMatch, alg: decoded.alg, keyIdHex: decoded.keyIdHex, message, sigHex: fmtHex(sigBytes), reason: `Algorithm mismatch (card=${decoded.algLabel}, pubkey=${pubKeyObj.algLabel})` };
  }
  let valid = false;
  try {
    valid = await verifyBytes(decoded.alg, pubKeyObj.publicBytes, sigBytes, msgBytes);
  } catch {
    valid = false;
  }
  return {
    valid,
    keyIdMatch,
    alg: decoded.alg,
    algLabel: decoded.algLabel,
    keyIdHex: decoded.keyIdHex,
    message,
    sigHex: fmtHex(sigBytes),
    reason: valid ? 'Signature cryptographically verified' : (keyIdMatch ? 'Signature INVALID (message or signature tampered)' : 'Signature INVALID (wrong Public Key)'),
  };
}

// Key-Sealed Data (Private Key writes -> Public Key verifies signature & decodes plaintext)
export async function buildKeySealedCardRecord({ alg, publicBytes, privateBytes, message, label = '' }) {
  const subtle = getSubtle();
  const keyIdBytes = computeKeyId(publicBytes);
  const keyIdHex = fmtHexCompact(keyIdBytes);
  const msgBytes = message instanceof Uint8Array ? message : _kpTextEnc.encode(String(message || ''));
  const salt = getRandomBytes(16);
  const iv = getRandomBytes(12);
  const aesKey = await hkdfAes256Key(publicBytes, salt, 'F532-PUB-SEAL-v1', ['encrypt']);
  const aad = concatBytes(new Uint8Array([F532_ALG_ID[alg] || 0]), keyIdBytes);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, msgBytes));
  const sigInput = concatBytes(aad, salt, iv, ct);
  const sig = await signBytes(alg, privateBytes, publicBytes, sigInput);
  const body = concatBytes(salt, iv, u16be(sig.length), sig, ct);
  return makeNdefCryptoRecord({
    cardType: 'key_sealed_data',
    alg,
    flags: 0,
    passwordProtected: false,
    keyIdHex,
    label,
    body,
  });
}

export async function openKeySealedCardRecord(rawDecoded, pubKeyObj) {
  const decoded = rehydrateDecodedF532Crypto(rawDecoded);
  if (decoded.cardType !== 'key_sealed_data') throw new Error(`Expected key_sealed_data card, got ${decoded.cardType}`);
  const d = decoded.data;
  if (d.length < 30) throw new Error('Malformed Key-Sealed Data card body');
  const salt = d.slice(0, 16);
  const iv = d.slice(16, 28);
  const sigLen = readU16be(d, 28);
  const sigBytes = d.slice(30, 30 + sigLen);
  const ct = d.slice(30 + sigLen);
  const keyIdMatch = decoded.keyIdHex === pubKeyObj.keyIdHex;

  if (decoded.alg !== pubKeyObj.alg) {
    return { valid: false, decrypted: false, keyIdMatch, alg: decoded.alg, keyIdHex: decoded.keyIdHex, message: '', reason: `Algorithm mismatch (card=${decoded.algLabel}, pubkey=${pubKeyObj.algLabel})` };
  }
  const aad = concatBytes(new Uint8Array([decoded.algId]), decoded.keyIdBytes);
  const sigInput = concatBytes(aad, salt, iv, ct);
  let valid = false;
  try {
    valid = await verifyBytes(decoded.alg, pubKeyObj.publicBytes, sigBytes, sigInput);
  } catch {
    valid = false;
  }
  if (!valid) {
    return { valid: false, decrypted: false, keyIdMatch, alg: decoded.alg, keyIdHex: decoded.keyIdHex, message: '', reason: keyIdMatch ? 'Private key signature INVALID (tampered)' : 'Public key does not match Private key signature' };
  }
  try {
    const subtle = getSubtle();
    const aesKey = await hkdfAes256Key(pubKeyObj.publicBytes, salt, 'F532-PUB-SEAL-v1', ['decrypt']);
    const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    return {
      valid: true,
      decrypted: true,
      keyIdMatch,
      alg: decoded.alg,
      algLabel: decoded.algLabel,
      keyIdHex: decoded.keyIdHex,
      message: _kpTextDec.decode(plain),
      reason: 'Signature verified & message decoded by Public Key',
    };
  } catch {
    return { valid: true, decrypted: false, keyIdMatch, alg: decoded.alg, keyIdHex: decoded.keyIdHex, message: '', reason: 'Decryption failed (wrong Public Key)' };
  }
}

// Confidential Encrypted Data (Public Key encrypts -> Private Key decrypts)
export async function buildEncryptedDataCardRecord({ alg, publicBytes, message, label = '' }) {
  const subtle = getSubtle();
  const keyIdBytes = computeKeyId(publicBytes);
  const keyIdHex = fmtHexCompact(keyIdBytes);
  const msgBytes = message instanceof Uint8Array ? message : _kpTextEnc.encode(String(message || ''));
  const iv = getRandomBytes(12);
  const aad = concatBytes(new Uint8Array([F532_ALG_ID[alg] || 0]), keyIdBytes);

  if (alg === 'p256' || alg === 'p384') {
    const crv = alg === 'p256' ? 'P-256' : 'P-384';
    const bitLen = alg === 'p256' ? 256 : 384;
    const ephem = await subtle.generateKey({ name: 'ECDH', namedCurve: crv }, true, ['deriveBits']);
    const ephemPubRaw = new Uint8Array(await subtle.exportKey('raw', ephem.publicKey));
    const peerKey = await subtle.importKey('raw', publicBytes, { name: 'ECDH', namedCurve: crv }, false, []);
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: peerKey }, ephem.privateKey, bitLen));
    const aesKey = await hkdfAes256Key(shared, ephemPubRaw, 'F532-ECIES-v1', ['encrypt']);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, msgBytes));
    const body = concatBytes(u16be(ephemPubRaw.length), ephemPubRaw, iv, ct);
    return makeNdefCryptoRecord({ cardType: 'encrypted_data', alg, flags: 0, passwordProtected: false, keyIdHex, label, body });
  }
  if (alg === 'x25519' || alg === 'ed25519') {
    const xPub = alg === 'ed25519' ? ed25519PubToX25519Pub(publicBytes) : publicBytes;
    const ephem = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const ephemPubRaw = new Uint8Array(await subtle.exportKey('raw', ephem.publicKey));
    const peerKey = await subtle.importKey('raw', xPub, { name: 'X25519' }, false, []);
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peerKey }, ephem.privateKey, 256));
    const aesKey = await hkdfAes256Key(shared, ephemPubRaw, 'F532-ECIES-v1', ['encrypt']);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, msgBytes));
    const body = concatBytes(u16be(ephemPubRaw.length), ephemPubRaw, iv, ct);
    return makeNdefCryptoRecord({ cardType: 'encrypted_data', alg, flags: 0, passwordProtected: false, keyIdHex, label, body });
  }
  if (alg === 'rsa2048') {
    const rawAes = getRandomBytes(32);
    const rsaPub = await subtle.importKey('spki', publicBytes, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    const wrapped = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, rsaPub, rawAes));
    const aesKey = await subtle.importKey('raw', rawAes, { name: 'AES-GCM' }, false, ['encrypt']);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, msgBytes));
    const body = concatBytes(u16be(wrapped.length), wrapped, iv, ct);
    return makeNdefCryptoRecord({ cardType: 'encrypted_data', alg, flags: 0, passwordProtected: false, keyIdHex, label, body });
  }
  throw new Error(`Encryption not supported for algorithm ${alg}`);
}

export async function decryptEncryptedDataCardRecord(rawDecoded, privKeyObj) {
  const decoded = rehydrateDecodedF532Crypto(rawDecoded);
  if (decoded.cardType !== 'encrypted_data') throw new Error(`Expected encrypted_data card, got ${decoded.cardType}`);
  const d = decoded.data;
  if (d.length < 16) throw new Error('Malformed Encrypted Data card body');
  const headLen = readU16be(d, 0);
  const headBytes = d.slice(2, 2 + headLen);
  const iv = d.slice(2 + headLen, 2 + headLen + 12);
  const ct = d.slice(2 + headLen + 12);
  const keyIdMatch = decoded.keyIdHex === privKeyObj.keyIdHex;

  if (decoded.alg !== privKeyObj.alg) {
    return { decrypted: false, keyIdMatch, alg: decoded.alg, keyIdHex: decoded.keyIdHex, message: '', reason: `Algorithm mismatch (card=${decoded.algLabel}, privkey=${privKeyObj.algLabel})` };
  }
  const subtle = getSubtle();
  const aad = concatBytes(new Uint8Array([decoded.algId]), decoded.keyIdBytes);
  try {
    let aesKey;
    if (decoded.alg === 'p256' || decoded.alg === 'p384') {
      const crv = decoded.alg === 'p256' ? 'P-256' : 'P-384';
      const bitLen = decoded.alg === 'p256' ? 256 : 384;
      const myPriv = await importEcPrivateFromRaw(decoded.alg, privKeyObj.privateBytes, privKeyObj.publicBytes, 'deriveBits');
      const ephemPub = await subtle.importKey('raw', headBytes, { name: 'ECDH', namedCurve: crv }, false, []);
      const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: ephemPub }, myPriv, bitLen));
      aesKey = await hkdfAes256Key(shared, headBytes, 'F532-ECIES-v1', ['decrypt']);
    } else if (decoded.alg === 'x25519' || decoded.alg === 'ed25519') {
      const xScalar = decoded.alg === 'ed25519' ? await ed25519PrivToX25519Priv(privKeyObj.privateBytes) : privKeyObj.privateBytes;
      const myPriv = await subtle.importKey('pkcs8', concatBytes(X25519_PKCS8_PREFIX, xScalar), { name: 'X25519' }, false, ['deriveBits']);
      const ephemPub = await subtle.importKey('raw', headBytes, { name: 'X25519' }, false, []);
      const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: ephemPub }, myPriv, 256));
      aesKey = await hkdfAes256Key(shared, headBytes, 'F532-ECIES-v1', ['decrypt']);
    } else if (decoded.alg === 'rsa2048') {
      const rsaPriv = await subtle.importKey('pkcs8', privKeyObj.privateBytes, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
      const rawAes = new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, rsaPriv, headBytes));
      aesKey = await subtle.importKey('raw', rawAes, { name: 'AES-GCM' }, false, ['decrypt']);
    } else {
      throw new Error(`Unsupported algorithm ${decoded.alg}`);
    }
    const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    return {
      decrypted: true,
      keyIdMatch,
      alg: decoded.alg,
      algLabel: decoded.algLabel,
      keyIdHex: decoded.keyIdHex,
      message: _kpTextDec.decode(plain),
      reason: 'Decrypted with matching Private Key',
    };
  } catch {
    return { decrypted: false, keyIdMatch, alg: decoded.alg, keyIdHex: decoded.keyIdHex, message: '', reason: 'Decryption failed (wrong Private Key or corrupted ciphertext)' };
  }
}

// Cryptographic Proof that Private Key matches Public Key
export async function verifyKeypairMatch(privKeyObj, pubKeyObj) {
  if (!privKeyObj || !pubKeyObj) {
    return { matched: false, reason: 'Both Private Key and Public Key are required' };
  }
  if (privKeyObj.alg !== pubKeyObj.alg) {
    return { matched: false, alg: privKeyObj.alg, keyIdHex: privKeyObj.keyIdHex, reason: `Algorithm mismatch (${privKeyObj.algLabel} vs ${pubKeyObj.algLabel})` };
  }
  if (privKeyObj.alg === 'x25519') {
    const subtle = getSubtle();
    const ephem = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const ephemPubRaw = new Uint8Array(await subtle.exportKey('raw', ephem.publicKey));
    const targetPub = await subtle.importKey('raw', pubKeyObj.publicBytes, { name: 'X25519' }, false, []);
    const s1 = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: targetPub }, ephem.privateKey, 256));
    const targetPriv = await subtle.importKey('pkcs8', concatBytes(X25519_PKCS8_PREFIX, privKeyObj.privateBytes), { name: 'X25519' }, false, ['deriveBits']);
    const ephemPubKey = await subtle.importKey('raw', ephemPubRaw, { name: 'X25519' }, false, []);
    const s2 = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: ephemPubKey }, targetPriv, 256));
    const matched = bytesEqual(s1, s2);
    return {
      matched,
      alg: privKeyObj.alg,
      algLabel: privKeyObj.algLabel,
      keyIdHex: pubKeyObj.keyIdHex,
      proofMethod: 'X25519 Ephemeral ECDH Proof',
      reason: matched ? 'Cryptographic X25519 keypair match verified' : 'Keys do NOT match',
    };
  }
  const challenge = getRandomBytes(32);
  try {
    const sig = await signBytes(privKeyObj.alg, privKeyObj.privateBytes, privKeyObj.publicBytes, challenge);
    const ok = await verifyBytes(pubKeyObj.alg, pubKeyObj.publicBytes, sig, challenge);
    return {
      matched: ok,
      alg: privKeyObj.alg,
      algLabel: privKeyObj.algLabel,
      keyIdHex: pubKeyObj.keyIdHex,
      proofMethod: `${privKeyObj.algLabel} Challenge-Sign Proof`,
      reason: ok ? 'Cryptographic keypair match verified via challenge-sign' : 'Keys do NOT match',
    };
  } catch (e) {
    return { matched: false, alg: privKeyObj.alg, keyIdHex: pubKeyObj.keyIdHex, reason: `Verification failed: ${e.message}` };
  }
}

export function packHiddenF532Crypto(cryptoRec) {
  const payload = encodeF532CryptoPayload({
    cardType: cryptoRec.card_type || cryptoRec.cardType || 'encrypted_data',
    alg: cryptoRec.alg || 'ed25519',
    flags: Number(cryptoRec.flags || 0),
    passwordProtected: Boolean(cryptoRec.password_protected ?? cryptoRec.passwordProtected),
    keyIdHex: cryptoRec.key_id || cryptoRec.keyIdHex || '',
    label: cryptoRec.label || '',
    data: cryptoRec.data_hex ? parseHex(cryptoRec.data_hex) : (cryptoRec.data || new Uint8Array(0)),
  });
  return concatBytes(new Uint8Array([0xF5, 0x34]), u16be(payload.length), payload);
}

export function unpackHiddenF532Crypto(afterBytes) {
  if (!afterBytes || afterBytes.length < 20) return null;
  for (let k = 0; k + 20 <= afterBytes.length; k++) {
    if (afterBytes[k] === 0xF5 && afterBytes[k + 1] === 0x34) {
      const len = readU16be(afterBytes, k + 2);
      if (len >= 16 && k + 4 + len <= afterBytes.length) {
        try {
          const decoded = decodeF532CryptoPayload(afterBytes.slice(k + 4, k + 4 + len));
          return { decoded, offset: k, totalBytes: 4 + len };
        } catch {}
      }
    }
  }
  return null;
}

export function extractF532CryptoRecordsFromTag(tag) {
  if (!tag) return [];
  const out = [];
  if (Array.isArray(tag.records)) {
    for (const r of tag.records) {
      if (r.kind === 'f532_crypto' && r.f532_crypto) {
        out.push({ record: r, decoded: r.f532_crypto, hiddenPostFe: false });
      }
    }
  }
  if (tag.hidden_data && tag.hidden_data.rawAfterFeHex) {
    try {
      const hidden = unpackHiddenF532Crypto(parseHex(tag.hidden_data.rawAfterFeHex));
      if (hidden && hidden.decoded) {
        out.push({ record: null, decoded: hidden.decoded, hiddenPostFe: true });
      }
    } catch {}
  }
  return out;
}
