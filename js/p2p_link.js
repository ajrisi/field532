// Field532 2-Unit PN532-to-PN532 Air-Gapped 13.56 MHz Link (ISO 18092 NFC-DEP)
// - Air-Gapped File Transfer (ISO 18092 NFC-DEP) at 106 / 212 / 424 kbps with CRC-32 + optional AES-128 encryption
// - Air-Gapped Encrypted Chat over NFC-DEP
// - Unit-to-Unit RF Link & Latency Benchmarker (PING/PONG)
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, concatBytes, equalBytes, parseHex } from './constants.js';
import { PN532Error } from './pn532.js';
import { aes128CbcEncrypt, aes128CbcDecrypt, aes128Cmac, sha256Bytes, sha256Hex } from './crypto_extra.js';
import { encodeRecords, decodeRecords } from './ndef.js';

export const DEP_MAGIC = new Uint8Array([0xF5, 0x32]);
export const PKT_META = 0x01;
export const PKT_CHUNK = 0x02;
export const PKT_EOF = 0x03;
export const PKT_CHAT = 0x04;
export const PKT_PING = 0x05;
export const PKT_PONG = 0x06;
export const PKT_ECDH = 0x07;
export const PKT_ACK = 0x80;
export const PKT_NACK = 0x81;

const SAS_WORDS = [
  'ALPHA', 'AMBER', 'ANCHOR', 'ATLAS', 'BADGE', 'BEACON', 'BIRCH', 'BLADE',
  'CEDAR', 'CIPHER', 'COBALT', 'COMET', 'CORAL', 'CREST', 'DELTA', 'DRIFT',
  'EAGLE', 'EMBER', 'EPOCH', 'FALCON', 'FIBER', 'FLINT', 'FORGE', 'FROST',
  'GAMMA', 'GLACIER', 'GRANITE', 'HARBOR', 'HELIX', 'IRON', 'IVORY', 'JADE',
  'KESTREL', 'LANCE', 'LASER', 'LOTUS', 'MATRIX', 'MERCURY', 'MISTRAL', 'NEXUS',
  'NOVA', 'OAK', 'OBSIDIAN', 'OMEGA', 'ONYX', 'ORBIT', 'OSPREY', 'PEAK',
  'PHOTON', 'PRISM', 'PULSE', 'QUARTZ', 'RADAR', 'RIDGE', 'ROVER', 'SABER',
  'SHIELD', 'SIGNAL', 'SLATE', 'SOLAR', 'SPARK', 'SUMMIT', 'TITAN', 'VECTOR',
];

const BUNDLE_MAGIC = new TextEncoder().encode('F532BNDL');

function getSubtleCrypto() {
  if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
    return globalThis.crypto.subtle;
  }
  throw new Error('WebCrypto ECDH (crypto.subtle) is unavailable in this runtime context');
}

export function formatShortAuthString(hashBytes) {
  const words = [];
  for (let i = 0; i < 6; i++) words.push(SAS_WORDS[hashBytes[i] & 0x3F]);
  const num = (((hashBytes[6] << 16) | (hashBytes[7] << 8) | hashBytes[8]) % 1000000).toString().padStart(6, '0');
  return {
    words: words.join('-'),
    digits: `${num.slice(0, 3)}-${num.slice(3, 6)}`,
    display: `${words.join('-')}  (${num.slice(0, 3)}-${num.slice(3, 6)})`,
  };
}

async function generateEcdhKeyPair() {
  const subtle = getSubtleCrypto();
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubRaw = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  return { privateKey: kp.privateKey, pubRaw };
}

async function deriveEcdhSession(privateKey, peerPubRaw, pubA, pubB, passphrase = '') {
  const subtle = getSubtleCrypto();
  const peerKey = await subtle.importKey('raw', peerPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: peerKey }, privateKey, 256));
  const enc = new TextEncoder();
  const psk = passphrase ? enc.encode(String(passphrase)) : new Uint8Array(0);
  const key16 = sha256Bytes(concatBytes(enc.encode('F532-ECDH-AES128'), shared, pubA, pubB, psk)).slice(0, 16);
  const sasHash = sha256Bytes(concatBytes(enc.encode('F532-ECDH-SAS'), shared, pubA, pubB));
  return { key16, sas: formatShortAuthString(sasHash) };
}

/**
 * Pack multiple files into a compact binary Field532 bundle (F532BNDL) with per-file SHA-256 digests.
 */
export function packFileBundle(files) {
  if (!Array.isArray(files) || !files.length) throw new Error('Bundle requires at least one file');
  const manifest = [];
  const bodies = [];
  for (const f of files) {
    const b = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes || []);
    manifest.push({
      name: String(f.filename || f.name || 'file.bin').slice(0, 96),
      mime: String(f.mime || 'application/octet-stream').slice(0, 64),
      size: b.length,
      sha256: sha256Hex(b),
    });
    bodies.push(b);
  }
  const hdrBytes = new TextEncoder().encode(JSON.stringify(manifest));
  const lenBuf = new Uint8Array(4);
  new DataView(lenBuf.buffer).setUint32(0, hdrBytes.length, false);
  const bytes = concatBytes(BUNDLE_MAGIC, lenBuf, hdrBytes, ...bodies);
  return {
    filename: `field532-bundle-${files.length}files.f532bundle`,
    mime: 'application/x-field532-bundle',
    bytes,
    manifest,
  };
}

/**
 * Unpack a Field532 binary bundle (F532BNDL) and verify every file's SHA-256 integrity digest.
 */
export function unpackFileBundle(bundleBytes) {
  if (!bundleBytes || bundleBytes.length < 12) return null;
  if (!equalBytes(bundleBytes.slice(0, 8), BUNDLE_MAGIC)) return null;
  const hdrLen = new DataView(bundleBytes.buffer, bundleBytes.byteOffset + 8, 4).getUint32(0, false);
  if (12 + hdrLen > bundleBytes.length) throw new Error('Corrupt F532BNDL bundle header length');
  const manifest = JSON.parse(new TextDecoder().decode(bundleBytes.slice(12, 12 + hdrLen)));
  let off = 12 + hdrLen;
  const files = [];
  for (const m of manifest) {
    const slice = bundleBytes.slice(off, off + m.size);
    if (slice.length !== m.size) throw new Error(`Truncated bundle entry: ${m.name}`);
    off += m.size;
    const calc = sha256Hex(slice);
    const shaValid = calc === m.sha256;
    if (!shaValid) throw new Error(`Bundle SHA-256 mismatch on ${m.name}`);
    files.push({ filename: m.name, mime: m.mime, size: m.size, sha256: calc, shaValid, bytes: slice });
  }
  return { isBundle: true, files };
}

export const DEP_CHUNK_SIZE = 196; // Fits comfortably inside 255-byte PN532 DEP frame
const P2P_SALT = parseHex('4649454C443533325032504C494E4B21'); // "FIELD532P2PLINK!"

// Standard IEEE 802.3 CRC-32
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
  CRC32_TABLE[i] = c >>> 0;
}

export function crc32(bytes) {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
  }
  return ((crc ^ 0xFFFFFFFF) >>> 0);
}

export function crc32Hex(bytes) {
  return crc32(bytes).toString(16).toUpperCase().padStart(8, '0');
}

function deriveLinkKey(passphrase) {
  return aes128Cmac(P2P_SALT, new TextEncoder().encode(String(passphrase)));
}

export function encryptLinkPayloadWithKey(plainBytes, key16) {
  const padLen = 16 - (plainBytes.length % 16);
  const padded = new Uint8Array(plainBytes.length + padLen);
  padded.set(plainBytes);
  padded.fill(padLen, plainBytes.length);
  const iv = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(iv);
  else for (let i = 0; i < 16; i++) iv[i] = Math.floor(Math.random() * 256);
  const ct = aes128CbcEncrypt(padded, key16, iv);
  const body = concatBytes(iv, ct);
  const mac = aes128Cmac(key16, body).slice(0, 8);
  return concatBytes(body, mac);
}

export function decryptLinkPayloadWithKey(encBytes, key16) {
  if (encBytes.length < 40) throw new Error('Encrypted payload too short');
  const body = encBytes.slice(0, -8);
  const macGot = encBytes.slice(-8);
  const macExp = aes128Cmac(key16, body).slice(0, 8);
  if (!equalBytes(macGot, macExp)) throw new Error('Key/passphrase mismatch or corrupted transfer (AES-CMAC failed)');
  const iv = body.slice(0, 16);
  const ct = body.slice(16);
  const padded = aes128CbcDecrypt(ct, key16, iv);
  const padLen = padded[padded.length - 1];
  if (padLen < 1 || padLen > 16) throw new Error('Invalid decrypted padding');
  return padded.slice(0, padded.length - padLen);
}

export function encryptLinkPayload(plainBytes, passphrase) {
  if (!passphrase) return plainBytes;
  return encryptLinkPayloadWithKey(plainBytes, deriveLinkKey(passphrase));
}

export function decryptLinkPayload(encBytes, passphrase) {
  if (!passphrase) return encBytes;
  return decryptLinkPayloadWithKey(encBytes, deriveLinkKey(passphrase));
}

export function encodeDepPacket(type, seq = 0, payload = new Uint8Array(0)) {
  const hdr = new Uint8Array([DEP_MAGIC[0], DEP_MAGIC[1], type & 0xFF, (seq >> 8) & 0xFF, seq & 0xFF]);
  return concatBytes(hdr, payload);
}

export function decodeDepPacket(buf) {
  if (!buf || buf.length < 5 || buf[0] !== DEP_MAGIC[0] || buf[1] !== DEP_MAGIC[1]) return null;
  return {
    type: buf[2],
    seq: (buf[3] << 8) | buf[4],
    payload: buf.slice(5),
  };
}

/**
 * Initiator: Establish ISO 18092 NFC-DEP link with a second PN532 in Target mode.
 * baudCode: 0 = 106 kbps, 1 = 212 kbps, 2 = 424 kbps.
 */
async function connectDepInitiator(drv, baudCode = 2) {
  const res = await drv.inJumpForDEP(1, baudCode & 0x03, 0, new Uint8Array(0));
  if (!res || res.length < 2 || res[0] !== 0x00) {
    throw new PN532Error(`No receiving PN532 unit found on 13.56 MHz (status=0x${res && res.length ? res[0].toString(16) : 'FF'})`);
  }
  return res[1]; // Tg number (typically 1)
}

async function exchangeDep(drv, tg, pkt, retries = 3) {
  let lastErr = null;
  for (let i = 0; i < retries; i++) {
    try {
      const r = await drv.inDataExchange(tg, pkt, 2500);
      if (r.status === 0) {
        const dec = decodeDepPacket(r.data);
        if (dec) return dec;
      }
      lastErr = new PN532Error(`DEP exchange error (status=0x${r.status.toString(16)})`, r.status);
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new PN532Error('DEP exchange failed');
}

/**
 * SENDER (Unit A): Send a file over 13.56 MHz ISO 18092 NFC-DEP to a listening PN532 (Unit B).
 */
export async function sendFileOverDep(drv, {
  filename = 'file.bin',
  mime = 'application/octet-stream',
  bytes,
  baudCode = 2,
  passphrase = '',
  useEcdh = false,
  onSas = null,
  onProgress = null,
  shouldStop = () => false,
} = {}) {
  const rawBytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
  const fileCrc = crc32Hex(rawBytes);
  const t0 = performance.now();

  const tg = await connectDepInitiator(drv, baudCode);

  let sessionKey16 = null;
  let sas = null;
  if (useEcdh) {
    const kp = await generateEcdhKeyPair();
    const peerResp = await exchangeDep(drv, tg, encodeDepPacket(PKT_ECDH, 0, kp.pubRaw));
    if (peerResp.type !== PKT_ECDH || peerResp.payload.length !== 65) {
      throw new PN532Error('Receiver did not complete Ephemeral ECDH P-256 handshake');
    }
    const derived = await deriveEcdhSession(kp.privateKey, peerResp.payload, kp.pubRaw, peerResp.payload, passphrase);
    sessionKey16 = derived.key16;
    sas = derived.sas;
    if (onSas) onSas(sas);
  }

  const encrypted = Boolean(sessionKey16 || passphrase);
  const wireBytes = sessionKey16
    ? encryptLinkPayloadWithKey(rawBytes, sessionKey16)
    : (passphrase ? encryptLinkPayload(rawBytes, passphrase) : rawBytes);
  const totalChunks = Math.max(1, Math.ceil(wireBytes.length / DEP_CHUNK_SIZE));

  // 1. Send META packet
  const metaJson = JSON.stringify({
    n: filename.slice(0, 64),
    m: mime.slice(0, 48),
    s: rawBytes.length,
    w: wireBytes.length,
    c: fileCrc,
    e: encrypted,
    dh: Boolean(sessionKey16),
    k: totalChunks,
  });
  const metaAck = await exchangeDep(drv, tg, encodeDepPacket(PKT_META, 0, new TextEncoder().encode(metaJson)));
  if (metaAck.type !== PKT_ACK) throw new PN532Error('Receiver rejected file metadata');

  // 2. Stream numbered CHUNKs
  let sentBytes = 0;
  for (let idx = 0; idx < totalChunks; idx++) {
    if (shouldStop()) throw new PN532Error('File transfer cancelled');
    const slice = wireBytes.slice(idx * DEP_CHUNK_SIZE, (idx + 1) * DEP_CHUNK_SIZE);
    const ack = await exchangeDep(drv, tg, encodeDepPacket(PKT_CHUNK, idx, slice));
    if (ack.type !== PKT_ACK) throw new PN532Error(`Receiver NACKed chunk ${idx}`);
    sentBytes += slice.length;
    const elapsedSec = Math.max(0.001, (performance.now() - t0) / 1000);
    if (onProgress) {
      onProgress({
        chunk: idx + 1,
        totalChunks,
        sentBytes,
        totalBytes: wireBytes.length,
        pct: Math.round((sentBytes / Math.max(1, wireBytes.length)) * 100),
        kbps: Math.round((sentBytes / 1024 / elapsedSec) * 10) / 10,
      });
    }
  }

  // 3. Send EOF & await CRC-32 confirmation
  const eofAck = await exchangeDep(drv, tg, encodeDepPacket(PKT_EOF, totalChunks));
  const elapsedMs = Math.round(performance.now() - t0);
  const kbps = Math.round((wireBytes.length / 1024 / Math.max(0.001, elapsedMs / 1000)) * 10) / 10;
  if (eofAck.type !== PKT_ACK) {
    const reason = new TextDecoder().decode(eofAck.payload) || 'CRC/Decryption mismatch on receiver';
    throw new PN532Error(`Receiver verification failed: ${reason}`);
  }
  await drv.inRelease(tg).catch(() => {});
  drv.log.add(`2-Unit DEP TX complete: ${filename} (${rawBytes.length}B, CRC32=${fileCrc}, ${kbps} KB/s${sas ? `, ECDH SAS=${sas.digits}` : ''})`, { level: 'tag', category: 'pn532' });
  return { filename, size: rawBytes.length, crc32: fileCrc, encrypted, ecdh: Boolean(sessionKey16), sas, chunks: totalChunks, elapsedMs, kbps };
}

/**
 * RECEIVER (Unit B): Listen in NFC-DEP Target mode to receive a file or bundle from a sending PN532 (Unit A).
 * Transparently handles Ephemeral ECDH P-256 handshake (PKT_ECDH) when initiated by Sender.
 */
export async function receiveFileOverDep(drv, {
  passphrase = '',
  onSas = null,
  onProgress = null,
  shouldStop = () => false,
} = {}) {
  await drv.tgInitAsTarget({ mode: 0x00, timeoutMs: 8000 });
  let meta = null;
  let sessionKey16 = null;
  let sas = null;
  const chunks = [];
  let rxBytes = 0;
  const t0 = performance.now();

  while (!shouldStop()) {
    const r = await drv.tgGetData(4000);
    if (r.status !== 0) throw new PN532Error(`DEP link ended before EOF (status=0x${r.status.toString(16)})`, r.status);
    const pkt = decodeDepPacket(r.data);
    if (!pkt) {
      await drv.tgSetData(encodeDepPacket(PKT_NACK, 0));
      continue;
    }

    if (pkt.type === PKT_ECDH && pkt.payload.length === 65) {
      const kp = await generateEcdhKeyPair();
      const derived = await deriveEcdhSession(kp.privateKey, pkt.payload, pkt.payload, kp.pubRaw, passphrase);
      sessionKey16 = derived.key16;
      sas = derived.sas;
      if (onSas) onSas(sas);
      await drv.tgSetData(encodeDepPacket(PKT_ECDH, 1, kp.pubRaw));
    } else if (pkt.type === PKT_META) {
      meta = JSON.parse(new TextDecoder().decode(pkt.payload));
      chunks.length = 0;
      rxBytes = 0;
      await drv.tgSetData(encodeDepPacket(PKT_ACK, 0));
    } else if (pkt.type === PKT_CHUNK && meta) {
      if (!chunks[pkt.seq]) rxBytes += pkt.payload.length;
      chunks[pkt.seq] = pkt.payload;
      await drv.tgSetData(encodeDepPacket(PKT_ACK, pkt.seq));
      const elapsedSec = Math.max(0.001, (performance.now() - t0) / 1000);
      if (onProgress) {
        onProgress({
          filename: meta.n,
          chunk: pkt.seq + 1,
          totalChunks: meta.k,
          sentBytes: rxBytes,
          totalBytes: meta.w,
          pct: Math.round((rxBytes / Math.max(1, meta.w)) * 100),
          kbps: Math.round((rxBytes / 1024 / elapsedSec) * 10) / 10,
        });
      }
    } else if (pkt.type === PKT_EOF && meta) {
      const wireBytes = concatBytes(...chunks.filter(Boolean));
      try {
        let plainBytes = wireBytes;
        if (meta.dh && sessionKey16) plainBytes = decryptLinkPayloadWithKey(wireBytes, sessionKey16);
        else if (meta.e) plainBytes = decryptLinkPayload(wireBytes, passphrase);
        const gotCrc = crc32Hex(plainBytes);
        if (gotCrc !== meta.c) {
          await drv.tgSetData(encodeDepPacket(PKT_NACK, pkt.seq, new TextEncoder().encode(`CRC32 mismatch (${gotCrc} != ${meta.c})`)));
          throw new PN532Error(`Received file CRC-32 mismatch (${gotCrc} != ${meta.c})`);
        }
        await drv.tgSetData(encodeDepPacket(PKT_ACK, pkt.seq));
        const elapsedMs = Math.round(performance.now() - t0);
        const kbps = Math.round((wireBytes.length / 1024 / Math.max(0.001, elapsedMs / 1000)) * 10) / 10;
        const bundle = unpackFileBundle(plainBytes);
        drv.log.add(`2-Unit DEP RX complete: ${meta.n} (${plainBytes.length}B, CRC32=${gotCrc} VALID, ${kbps} KB/s${sas ? `, ECDH SAS=${sas.digits}` : ''})`, { level: 'tag', category: 'pn532' });
        return {
          filename: meta.n,
          mime: meta.m || 'application/octet-stream',
          bytes: plainBytes,
          size: plainBytes.length,
          crc32: gotCrc,
          crcValid: true,
          encrypted: Boolean(meta.e),
          ecdh: Boolean(meta.dh && sessionKey16),
          sas,
          bundleFiles: bundle ? bundle.files : null,
          elapsedMs,
          kbps,
        };
      } catch (e) {
        await drv.tgSetData(encodeDepPacket(PKT_NACK, pkt.seq, new TextEncoder().encode(e.message))).catch(() => {});
        throw e;
      }
    }
  }
  throw new PN532Error('Receive cancelled');
}

/**
 * SENDER (Unit A): Send an encrypted or plain chat message over 13.56 MHz DEP and receive Target's reply.
 */
export async function sendChatOverDep(drv, message, { baudCode = 2, passphrase = '' } = {}) {
  const tg = await connectDepInitiator(drv, baudCode);
  const raw = new TextEncoder().encode(String(message || ''));
  const wire = passphrase ? encryptLinkPayload(raw, passphrase) : raw;
  const reply = await exchangeDep(drv, tg, encodeDepPacket(PKT_CHAT, 0, wire));
  await drv.inRelease(tg).catch(() => {});
  const replyBytes = (reply.type === PKT_CHAT && reply.payload.length)
    ? (passphrase ? decryptLinkPayload(reply.payload, passphrase) : reply.payload)
    : new Uint8Array(0);
  return {
    sent: message,
    ack: reply.type === PKT_ACK || reply.type === PKT_CHAT,
    replyText: new TextDecoder('utf-8', { fatal: false }).decode(replyBytes),
  };
}

/**
 * RECEIVER (Unit B): Listen for one incoming 13.56 MHz DEP chat message and send back an optional auto-reply.
 */
export async function receiveChatOverDep(drv, { passphrase = '', replyText = 'ACK' } = {}) {
  await drv.tgInitAsTarget({ mode: 0x00, timeoutMs: 8000 });
  const r = await drv.tgGetData(5000);
  if (r.status !== 0) throw new PN532Error(`Chat listen ended (status=0x${r.status.toString(16)})`, r.status);
  const pkt = decodeDepPacket(r.data);
  if (!pkt || pkt.type !== PKT_CHAT) {
    await drv.tgSetData(encodeDepPacket(PKT_NACK, 0));
    throw new PN532Error('Received non-chat DEP frame');
  }
  const plain = passphrase ? decryptLinkPayload(pkt.payload, passphrase) : pkt.payload;
  const text = new TextDecoder('utf-8', { fatal: false }).decode(plain);
  const repRaw = new TextEncoder().encode(String(replyText || ''));
  const repWire = passphrase ? encryptLinkPayload(repRaw, passphrase) : repRaw;
  await drv.tgSetData(encodeDepPacket(PKT_CHAT, 0, repWire));
  return { text, encrypted: Boolean(passphrase) };
}

/**
 * Unit-to-Unit RF Link & Speed Benchmarker (Initiator side): sends N 64-byte PING packets and times PONG replies.
 */
export async function benchmarkTwoUnitLink(drv, { count = 8, baudCode = 2 } = {}) {
  const tg = await connectDepInitiator(drv, baudCode);
  const times = [];
  let ok = 0;
  const payload = new Uint8Array(64);
  for (let i = 0; i < 64; i++) payload[i] = i;

  for (let i = 0; i < count; i++) {
    const t0 = performance.now();
    try {
      const resp = await exchangeDep(drv, tg, encodeDepPacket(PKT_PING, i, payload), 1);
      if (resp.type === PKT_PONG && resp.seq === i) {
        ok++;
        times.push(Math.round((performance.now() - t0) * 10) / 10);
      }
    } catch {}
  }
  await drv.inRelease(tg).catch(() => {});
  const avgMs = times.length ? Math.round((times.reduce((a, b) => a + b, 0) / times.length) * 10) / 10 : null;
  const minMs = times.length ? Math.min(...times) : null;
  const maxMs = times.length ? Math.max(...times) : null;
  const baudNames = { 0: '106 kbps', 1: '212 kbps', 2: '424 kbps' };
  return {
    baud: baudNames[baudCode] || '424 kbps',
    count, ok,
    lossPct: Math.round(((count - ok) / count) * 100),
    avgMs, minMs, maxMs,
  };
}

/**
 * Unit-to-Unit RF Link Benchmarker (Target Responder side): echoes N PING frames as PONG.
 */
export async function respondTwoUnitPing(drv, { count = 8, shouldStop = () => false } = {}) {
  await drv.tgInitAsTarget({ mode: 0x00, timeoutMs: 8000 });
  let echoed = 0;
  for (let i = 0; i < count && !shouldStop(); i++) {
    const r = await drv.tgGetData(3000);
    if (r.status !== 0) break;
    const pkt = decodeDepPacket(r.data);
    if (pkt && pkt.type === PKT_PING) {
      await drv.tgSetData(encodeDepPacket(PKT_PONG, pkt.seq, pkt.payload));
      echoed++;
    } else {
      await drv.tgSetData(encodeDepPacket(PKT_ACK, 0));
    }
  }
  return { echoed };
}

/**
 * Dual-Unit Contactless Docking / Alignment Sensor (Initiator single step):
 * Sends one 16-byte DEP PING and scores alignment quality (0-100%) from link lock & latency.
 */
export async function dockingPingStep(drv, { baudCode = 2, seq = 0 } = {}) {
  const t0 = performance.now();
  try {
    const tg = await connectDepInitiator(drv, baudCode);
    const resp = await exchangeDep(drv, tg, encodeDepPacket(PKT_PING, seq, new Uint8Array(16).fill(0xD0)), 1);
    await drv.inRelease(tg).catch(() => {});
    const ms = Math.round((performance.now() - t0) * 10) / 10;
    if (resp.type === PKT_PONG) {
      // Score 100% for <=25ms down to 25% for >=180ms
      const qualityPct = Math.max(25, Math.min(100, Math.round(100 - Math.max(0, ms - 25) * 0.48)));
      const state = qualityPct >= 75 ? 'DOCKED / ALIGNED' : 'WEAK / MISALIGNED';
      return { docked: true, ms, qualityPct, state };
    }
  } catch {}
  return { docked: false, ms: null, qualityPct: 0, state: 'UNDOCKED / NO LINK' };
}

/**
 * Dual-Unit Contactless Docking Beacon (Target side):
 * Continuously answers incoming DEP PING frames until shouldStop() returns true.
 */
export async function runDockingBeaconTarget(drv, { maxPings = 0, onPing = null, shouldStop = () => false } = {}) {
  let count = 0;
  while (!shouldStop() && (maxPings === 0 || count < maxPings)) {
    try {
      await drv.tgInitAsTarget({ mode: 0x00, timeoutMs: 1500 });
      const r = await drv.tgGetData(1500);
      if (r.status === 0) {
        const pkt = decodeDepPacket(r.data);
        if (pkt && pkt.type === PKT_PING) {
          await drv.tgSetData(encodeDepPacket(PKT_PONG, pkt.seq, pkt.payload));
          count++;
          if (onPing) onPing(count);
        }
      }
    } catch {}
  }
  return { count };
}

// =============================================================================
// ISO/IEC 18092 NFCIP-1 Peer-to-Peer LLCP 1.1 + SNEP v1.0 NDEF Beam
// =============================================================================

export const LLCP_MAGIC = new Uint8Array([0x46, 0x66, 0x6D]);

export const LLCP_PTYPE_SYMM = 0x00;
export const LLCP_PTYPE_PAX = 0x01;
export const LLCP_PTYPE_AGF = 0x02;
export const LLCP_PTYPE_UI = 0x03;
export const LLCP_PTYPE_CONNECT = 0x04;
export const LLCP_PTYPE_DISC = 0x05;
export const LLCP_PTYPE_CC = 0x06;
export const LLCP_PTYPE_DM = 0x07;
export const LLCP_PTYPE_FRMR = 0x08;
export const LLCP_PTYPE_SNL = 0x09;
export const LLCP_PTYPE_I = 0x0C;
export const LLCP_PTYPE_RR = 0x0D;
export const LLCP_PTYPE_RNR = 0x0E;

export const LLCP_PTYPE_NAMES = {
  0x00: 'SYMM (Symmetry)',
  0x01: 'PAX (Parameter Exchange)',
  0x02: 'AGF (Aggregated Frame)',
  0x03: 'UI (Unnumbered Information)',
  0x04: 'CONNECT',
  0x05: 'DISC (Disconnect)',
  0x06: 'CC (Connection Complete)',
  0x07: 'DM (Disconnected Mode)',
  0x08: 'FRMR (Frame Reject)',
  0x09: 'SNL (Service Name Lookup)',
  0x0C: 'I (Information)',
  0x0D: 'RR (Receive Ready)',
  0x0E: 'RNR (Receive Not Ready)',
};

export const LLCP_SAP_SDP = 0x01;
export const LLCP_SAP_SNEP = 0x04;
export const LLCP_DEFAULT_LOCAL_SAP = 0x20;
export const LLCP_SNEP_SERVICE_NAME = 'urn:nfc:sn:snep';

export const SNEP_VERSION_1_0 = 0x10;
export const SNEP_REQ_CONTINUE = 0x00;
export const SNEP_REQ_GET = 0x01;
export const SNEP_REQ_PUT = 0x02;
export const SNEP_REQ_REJECT = 0x7F;
export const SNEP_RESP_CONTINUE = 0x80;
export const SNEP_RESP_SUCCESS = 0x81;
export const SNEP_RESP_NOT_FOUND = 0xC0;
export const SNEP_RESP_EXCESS_DATA = 0xC1;
export const SNEP_RESP_BAD_REQUEST = 0xC2;
export const SNEP_RESP_NOT_IMPLEMENTED = 0xE0;
export const SNEP_RESP_UNSUPPORTED_VER = 0xE1;
export const SNEP_RESP_REJECT = 0xFF;

export const SNEP_CODE_NAMES = {
  0x00: 'Continue (Request)',
  0x01: 'GET',
  0x02: 'PUT',
  0x7F: 'Reject (Request)',
  0x80: 'Continue (0x80)',
  0x81: 'Success (0x81)',
  0xC0: 'Not Found (0xC0)',
  0xC1: 'Excess Data (0xC1)',
  0xC2: 'Bad Request (0xC2)',
  0xE0: 'Not Implemented (0xE0)',
  0xE1: 'Unsupported Version (0xE1)',
  0xFF: 'Reject (0xFF)',
};

function _decodeLlcpParamTlvs(bytes) {
  const out = { miux: null, miu: null, wks: null, ltoMs: null, rw: null, serviceName: '', opt: null };
  if (!bytes || !bytes.length) return out;
  let pos = 0;
  while (pos + 2 <= bytes.length) {
    const t = bytes[pos];
    const l = bytes[pos + 1];
    if (pos + 2 + l > bytes.length) break;
    const v = bytes.subarray(pos + 2, pos + 2 + l);
    if (t === 0x01 && l === 1) {
      out.version = v[0];
      out.versionStr = `${(v[0] >>> 4) & 0x0F}.${v[0] & 0x0F}`;
    } else if (t === 0x02 && l === 2) {
      const miux = ((v[0] & 0x07) << 8) | v[1];
      out.miux = miux;
      out.miu = 128 + miux;
    } else if (t === 0x03 && l === 2) {
      out.wks = (v[0] << 8) | v[1];
    } else if (t === 0x04 && l === 1) {
      out.ltoMs = v[0] * 10;
    } else if (t === 0x05 && l === 1) {
      out.rw = v[0] & 0x0F;
    } else if (t === 0x06) {
      out.serviceName = new TextDecoder('utf-8', { fatal: false }).decode(v);
    } else if (t === 0x07 && l === 1) {
      out.opt = v[0] & 0x03;
    }
    pos += 2 + l;
  }
  return out;
}

/**
 * Build NFC Forum LLCP 1.1 ATR_REQ / ATR_RES General Bytes starting with magic 46 66 6D.
 */
export function buildLlcpGeneralBytes({
  version = 0x11,
  miux = 120,
  wks = 0x0013, // Bit 0 (Link), Bit 1 (SDP), Bit 4 (SNEP SAP 0x04)
  lto = 100,    // 100 * 10ms = 1000ms Link Timeout
  opt = 0x03,   // Class 3 (Connectionless + Connection-oriented)
} = {}) {
  const m = Math.max(0, Math.min(0x7FF, Number(miux) || 0));
  return new Uint8Array([
    0x46, 0x66, 0x6D,
    0x01, 0x01, version & 0xFF,
    0x02, 0x02, (m >>> 8) & 0x07, m & 0xFF,
    0x03, 0x02, (wks >>> 8) & 0xFF, wks & 0xFF,
    0x04, 0x01, lto & 0xFF,
    0x07, 0x01, opt & 0x03,
  ]);
}

export function parseLlcpGeneralBytes(gb) {
  if (!gb || gb.length < 3) return null;
  // Find 46 66 6D magic at offset 0 (or after optional prefix)
  let off = -1;
  for (let i = 0; i + 3 <= gb.length; i++) {
    if (gb[i] === 0x46 && gb[i + 1] === 0x66 && gb[i + 2] === 0x6D) {
      off = i;
      break;
    }
  }
  if (off < 0) return null;
  const params = _decodeLlcpParamTlvs(gb.subarray(off + 3));
  return {
    valid: true,
    version: params.version ?? 0x11,
    versionStr: params.versionStr || '1.1',
    miu: params.miu ?? 128,
    wks: params.wks ?? 0x0001,
    snepAdvertised: Boolean((params.wks ?? 0) & (1 << LLCP_SAP_SNEP)),
    ltoMs: params.ltoMs ?? 100,
    opt: params.opt ?? 0x03,
    rawHex: fmtHex(gb.subarray(off)),
  };
}

/**
 * Encode an NFC Forum LLCP 1.1 PDU.
 */
export function encodeLlcpPdu({
  dsap = 0,
  ptype = LLCP_PTYPE_SYMM,
  ssap = 0,
  ns = 0,
  nr = 0,
  info = new Uint8Array(0),
} = {}) {
  const b0 = ((dsap & 0x3F) << 2) | ((ptype >>> 2) & 0x03);
  const b1 = ((ptype & 0x03) << 6) | (ssap & 0x3F);
  const body = info instanceof Uint8Array ? info : new Uint8Array(info || []);
  if (ptype === LLCP_PTYPE_I) {
    const seq = ((ns & 0x0F) << 4) | (nr & 0x0F);
    return concatBytes(new Uint8Array([b0, b1, seq]), body);
  }
  if (ptype === LLCP_PTYPE_RR || ptype === LLCP_PTYPE_RNR) {
    return new Uint8Array([b0, b1, nr & 0x0F]);
  }
  return body.length ? concatBytes(new Uint8Array([b0, b1]), body) : new Uint8Array([b0, b1]);
}

/**
 * Decode an NFC Forum LLCP 1.1 PDU.
 */
export function decodeLlcpPdu(buf) {
  if (!buf || buf.length < 2) return null;
  const dsap = (buf[0] >>> 2) & 0x3F;
  const ptype = ((buf[0] & 0x03) << 2) | ((buf[1] >>> 6) & 0x03);
  const ssap = buf[1] & 0x3F;
  const hasSeq = ptype === LLCP_PTYPE_I || ptype === LLCP_PTYPE_RR || ptype === LLCP_PTYPE_RNR;
  if (hasSeq && buf.length < 3) return null;
  const headerLen = hasSeq ? 3 : 2;
  const ns = ptype === LLCP_PTYPE_I ? ((buf[2] >>> 4) & 0x0F) : 0;
  const nr = hasSeq ? (buf[2] & 0x0F) : 0;
  const info = buf.subarray(headerLen);
  const hasParamTlvs = ptype === LLCP_PTYPE_CONNECT || ptype === LLCP_PTYPE_CC || ptype === LLCP_PTYPE_PAX;
  return {
    dsap,
    ptype,
    ptypeName: LLCP_PTYPE_NAMES[ptype] || `PTYPE 0x${ptype.toString(16).toUpperCase()}`,
    ssap,
    hasSeq,
    ns,
    nr,
    headerLen,
    info,
    params: hasParamTlvs ? _decodeLlcpParamTlvs(info) : null,
  };
}

/**
 * Encode an NFC Forum SNEP v1.0 request or response frame.
 */
export function encodeSnepFrame(code, information = new Uint8Array(0), {
  version = SNEP_VERSION_1_0,
  acceptableLength = null,
} = {}) {
  const rawInfo = information instanceof Uint8Array ? information : new Uint8Array(information || []);
  let payload = rawInfo;
  if (code === SNEP_REQ_GET && acceptableLength !== null) {
    const acc = new Uint8Array(4);
    new DataView(acc.buffer).setUint32(0, Number(acceptableLength) >>> 0, false);
    payload = concatBytes(acc, rawInfo);
  }
  const hdr = new Uint8Array(6);
  hdr[0] = version & 0xFF;
  hdr[1] = code & 0xFF;
  new DataView(hdr.buffer).setUint32(2, payload.length >>> 0, false);
  return payload.length ? concatBytes(hdr, payload) : hdr;
}

/**
 * Decode an NFC Forum SNEP v1.0 request or response frame.
 */
export function decodeSnepFrame(buf) {
  if (!buf || buf.length < 6) return null;
  const version = buf[0];
  const major = (version >>> 4) & 0x0F;
  const minor = version & 0x0F;
  if (major !== 1) return null;
  const code = buf[1];
  const declaredLength = new DataView(buf.buffer, buf.byteOffset + 2, 4).getUint32(0, false);
  const avail = buf.length - 6;
  const complete = avail >= declaredLength;
  const body = buf.subarray(6, 6 + Math.min(avail, declaredLength));
  let acceptableLength = null;
  let ndefBytes = body;
  if (code === SNEP_REQ_GET && body.length >= 4) {
    acceptableLength = new DataView(body.buffer, body.byteOffset, 4).getUint32(0, false);
    ndefBytes = body.subarray(4);
  }
  return {
    version,
    versionStr: `${major}.${minor}`,
    code,
    codeName: SNEP_CODE_NAMES[code] || `0x${code.toString(16).toUpperCase().padStart(2, '0')}`,
    isRequest: (code & 0x80) === 0,
    declaredLength,
    availableBytes: avail,
    complete,
    acceptableLength,
    ndefBytes,
  };
}

/**
 * Build a complete wire-exact LLCP I-PDU carrying a SNEP v1.0 PUT frame.
 */
export function buildLlcpSnepPutFrame(ndefInput, {
  dsap = LLCP_SAP_SNEP,
  ssap = LLCP_DEFAULT_LOCAL_SAP,
  ns = 0,
  nr = 0,
} = {}) {
  const ndefBytes = ndefInput instanceof Uint8Array
    ? ndefInput
    : (Array.isArray(ndefInput) ? encodeRecords(ndefInput) : new Uint8Array(0));
  const snep = encodeSnepFrame(SNEP_REQ_PUT, ndefBytes);
  return encodeLlcpPdu({ dsap, ptype: LLCP_PTYPE_I, ssap, ns, nr, info: snep });
}

/**
 * Parse a raw binary LLCP + SNEP v1.0 (or bare SNEP v1.0) NDEF beam capture (.bin).
 * Strictly validates exact SNEP uint32BE length framing so Type 2 / MIFARE dumps never false-match.
 */
export function parseLlcpSnepCapture(bytes) {
  if (!bytes || bytes.length < 6) return null;
  const validCodes = new Set([
    SNEP_REQ_GET, SNEP_REQ_PUT, SNEP_RESP_CONTINUE, SNEP_RESP_SUCCESS,
  ]);

  // 1. Check LLCP I-PDU (3B header) or UI-PDU (2B header) carrying SNEP v1.0
  const llcp = decodeLlcpPdu(bytes);
  if (
    llcp
    && (llcp.ptype === LLCP_PTYPE_I || llcp.ptype === LLCP_PTYPE_UI)
    && (llcp.dsap === LLCP_SAP_SNEP || llcp.ssap === LLCP_SAP_SNEP || llcp.dsap >= 0x10)
    && llcp.info.length >= 6
    && llcp.info[0] === SNEP_VERSION_1_0
    && validCodes.has(llcp.info[1])
  ) {
    const snep = decodeSnepFrame(llcp.info);
    if (snep && snep.declaredLength === llcp.info.length - 6) {
      if ((snep.code === SNEP_REQ_PUT || snep.code === SNEP_REQ_GET) && snep.ndefBytes.length < 3) {
        return null;
      }
      let records = [];
      if (snep.ndefBytes.length) {
        try { records = decodeRecords(snep.ndefBytes); } catch { return null; }
        if (!records.length && snep.code === SNEP_REQ_PUT) return null;
      }
      return {
        valid: true,
        framing: llcp.ptype === LLCP_PTYPE_I ? 'llcp_i' : 'llcp_ui',
        llcp,
        snep,
        ndefBytes: new Uint8Array(snep.ndefBytes),
        records,
        rawBytes: new Uint8Array(bytes),
      };
    }
  }

  // 2. Check bare SNEP v1.0 frame (6B header + exact NDEF length)
  if (bytes[0] === SNEP_VERSION_1_0 && validCodes.has(bytes[1])) {
    const snep = decodeSnepFrame(bytes);
    if (snep && snep.declaredLength === bytes.length - 6) {
      if ((snep.code === SNEP_REQ_PUT || snep.code === SNEP_REQ_GET) && snep.ndefBytes.length < 3) {
        return null;
      }
      let records = [];
      if (snep.ndefBytes.length) {
        try { records = decodeRecords(snep.ndefBytes); } catch { return null; }
        if (!records.length && snep.code === SNEP_REQ_PUT) return null;
      }
      return {
        valid: true,
        framing: 'snep_raw',
        llcp: null,
        snep,
        ndefBytes: new Uint8Array(snep.ndefBytes),
        records,
        rawBytes: new Uint8Array(bytes),
      };
    }
  }

  return null;
}

/**
 * Live PN532 NFCIP-1 Initiator: Push an NDEF message to a phone or second PN532 over LLCP 1.1 + SNEP v1.0 PUT.
 */
export async function pushSnepNdefOverDep(drv, ndefInput, {
  baudCode = 2,
  activeMode = true,
  useServiceName = false,
  localSap = LLCP_DEFAULT_LOCAL_SAP,
  maxFragmentBytes = 0,
  timeoutMs = 3000,
  shouldStop = () => false,
} = {}) {
  const ndefBytes = ndefInput instanceof Uint8Array
    ? ndefInput
    : (Array.isArray(ndefInput) ? encodeRecords(ndefInput) : new Uint8Array(0));
  if (!ndefBytes.length) {
    throw new PN532Error('Cannot beam an empty NDEF message over SNEP');
  }

  const br = baudCode & 0x03;
  const act = activeMode ? 1 : 0;
  const gi = buildLlcpGeneralBytes({ miux: 120 });
  const isPassiveFelica = !act && (br === 1 || br === 2);
  const nextMask = isPassiveFelica ? 0x05 : 0x04;
  const extra = isPassiveFelica
    ? concatBytes(new Uint8Array([0x00, 0xFF, 0xFF, 0x00, 0x00]), gi)
    : gi;

  const jumpRes = await drv.inJumpForDEP(act, br, nextMask, extra);
  if (!jumpRes || jumpRes.length < 2 || jumpRes[0] !== 0x00) {
    const st = jumpRes && jumpRes.length ? jumpRes[0] : 0xFF;
    throw new PN532Error(`No NFCIP-1 / LLCP peer answered on 13.56 MHz (status=0x${st.toString(16).toUpperCase().padStart(2, '0')})`, st);
  }
  const tg = jumpRes[1];
  const peerGt = jumpRes.length > 17 ? jumpRes.subarray(17) : new Uint8Array(0);
  const peerLlcp = parseLlcpGeneralBytes(peerGt);

  const symmPdu = encodeLlcpPdu({ dsap: 0, ptype: LLCP_PTYPE_SYMM, ssap: 0 });
  const transceiveLlcp = async (txPdu) => {
    const r = await drv.inDataExchange(tg, txPdu, timeoutMs);
    if (r.status !== 0) {
      throw new PN532Error(`LLCP DEP exchange failed (status=0x${r.status.toString(16).toUpperCase().padStart(2, '0')})`, r.status);
    }
    const dec = decodeLlcpPdu(r.data);
    if (!dec) throw new PN532Error(`Malformed LLCP PDU from peer (${fmtHex(r.data)})`);
    return dec;
  };

  try {
    // 1. Send LLCP CONNECT to SAP 0x04 (or SAP 0x01 SDP with SN="urn:nfc:sn:snep")
    const miuxTlv = new Uint8Array([0x02, 0x02, 0x00, 120]);
    const rwTlv = new Uint8Array([0x05, 0x01, 0x04]);
    let dsap = LLCP_SAP_SNEP;
    let connInfo = concatBytes(miuxTlv, rwTlv);
    if (useServiceName) {
      dsap = LLCP_SAP_SDP;
      const snBytes = new TextEncoder().encode(LLCP_SNEP_SERVICE_NAME);
      connInfo = concatBytes(miuxTlv, rwTlv, new Uint8Array([0x06, snBytes.length]), snBytes);
    }
    let rx = await transceiveLlcp(encodeLlcpPdu({
      dsap,
      ptype: LLCP_PTYPE_CONNECT,
      ssap: localSap,
      info: connInfo,
    }));
    for (let spin = 0; rx.ptype === LLCP_PTYPE_SYMM && spin < 10 && !shouldStop(); spin++) {
      rx = await transceiveLlcp(symmPdu);
    }
    if (rx.ptype === LLCP_PTYPE_DM) {
      const reason = rx.info.length ? rx.info[0] : 0;
      throw new PN532Error(`Peer rejected LLCP SNEP connection (DM reason=0x${reason.toString(16).toUpperCase().padStart(2, '0')})`);
    }
    if (rx.ptype !== LLCP_PTYPE_CC) {
      throw new PN532Error(`Expected LLCP Connection Complete (CC), got ${rx.ptypeName}`);
    }

    const remoteSap = rx.ssap || LLCP_SAP_SNEP;
    const negotiatedMiu = rx.params?.miu || 128;
    const fragLimit = Math.max(16, Math.min(240, maxFragmentBytes > 0 ? maxFragmentBytes : negotiatedMiu));

    // 2. Build SNEP v1.0 PUT frame and fragment across LLCP I-PDUs if > MIU
    const snepPut = encodeSnepFrame(SNEP_REQ_PUT, ndefBytes);
    const totalFrags = Math.max(1, Math.ceil(snepPut.length / fragLimit));
    let ns = 0;
    let nr = 0;

    // Send first SNEP PUT fragment
    const firstChunk = snepPut.subarray(0, Math.min(fragLimit, snepPut.length));
    rx = await transceiveLlcp(encodeLlcpPdu({
      dsap: remoteSap,
      ptype: LLCP_PTYPE_I,
      ssap: localSap,
      ns,
      nr,
      info: firstChunk,
    }));
    ns = (ns + 1) & 0x0F;

    if (totalFrags > 1) {
      // Await SNEP Continue (0x80) inside an I-PDU from peer
      for (let spin = 0; (rx.ptype === LLCP_PTYPE_SYMM || rx.ptype === LLCP_PTYPE_RR) && spin < 12 && !shouldStop(); spin++) {
        rx = await transceiveLlcp(symmPdu);
      }
      if (rx.ptype !== LLCP_PTYPE_I) {
        throw new PN532Error(`Expected SNEP Continue I-PDU for multi-fragment beam, got ${rx.ptypeName}`);
      }
      nr = (rx.ns + 1) & 0x0F;
      const contSnep = decodeSnepFrame(rx.info);
      if (!contSnep || contSnep.code !== SNEP_RESP_CONTINUE) {
        throw new PN532Error(`Peer rejected fragmented SNEP PUT (${contSnep ? contSnep.codeName : 'invalid SNEP response'})`);
      }

      // Stream remaining SNEP PUT fragments
      for (let fIdx = 1; fIdx < totalFrags; fIdx++) {
        if (shouldStop()) throw new PN532Error('SNEP beam cancelled');
        const chunk = snepPut.subarray(fIdx * fragLimit, Math.min((fIdx + 1) * fragLimit, snepPut.length));
        rx = await transceiveLlcp(encodeLlcpPdu({
          dsap: remoteSap,
          ptype: LLCP_PTYPE_I,
          ssap: localSap,
          ns,
          nr,
          info: chunk,
        }));
        ns = (ns + 1) & 0x0F;
        if (rx.ptype === LLCP_PTYPE_I && fIdx < totalFrags - 1) {
          nr = (rx.ns + 1) & 0x0F;
        }
      }
    }

    // 3. Await SNEP Success (0x81) inside an I-PDU
    for (let spin = 0; (rx.ptype === LLCP_PTYPE_SYMM || rx.ptype === LLCP_PTYPE_RR) && spin < 12 && !shouldStop(); spin++) {
      rx = await transceiveLlcp(symmPdu);
    }
    if (rx.ptype !== LLCP_PTYPE_I) {
      throw new PN532Error(`Expected SNEP Success (0x81) I-PDU, got ${rx.ptypeName}`);
    }
    nr = (rx.ns + 1) & 0x0F;
    const finalSnep = decodeSnepFrame(rx.info);
    if (!finalSnep || finalSnep.code !== SNEP_RESP_SUCCESS) {
      throw new PN532Error(`Peer returned SNEP error: ${finalSnep ? finalSnep.codeName : fmtHex(rx.info)}`);
    }

    // Acknowledge with RR and cleanly disconnect LLCP data link
    try {
      const rrAck = await transceiveLlcp(encodeLlcpPdu({
        dsap: remoteSap,
        ptype: LLCP_PTYPE_RR,
        ssap: localSap,
        nr,
      }));
      if (rrAck.ptype !== LLCP_PTYPE_DISC && rrAck.ptype !== LLCP_PTYPE_DM) {
        await drv.inDataExchange(tg, encodeLlcpPdu({
          dsap: remoteSap,
          ptype: LLCP_PTYPE_DISC,
          ssap: localSap,
        }), 800).catch(() => {});
      }
    } catch {}

    await drv.inRelease(tg).catch(() => {});
    const baudLabels = { 0: '106 kbps', 1: '212 kbps', 2: '424 kbps' };
    const wireBytes = buildLlcpSnepPutFrame(ndefBytes, { dsap: LLCP_SAP_SNEP, ssap: localSap });
    if (drv.log && typeof drv.log.add === 'function') {
      drv.log.add(`SNEP v1.0 Beam PUT complete: ${ndefBytes.length}B NDEF (${totalFrags} LLCP I-PDU${totalFrags > 1 ? 's' : ''}, ${baudLabels[br] || '424 kbps'}, ${activeMode ? 'Active' : 'Passive'} DEP)`, { level: 'tag', category: 'ndef' });
    }
    return {
      ndefBytes,
      sentBytes: ndefBytes.length,
      fragments: totalFrags,
      remoteSap,
      localSap,
      negotiatedMiu,
      peerLlcp,
      responseCode: finalSnep.code,
      responseName: finalSnep.codeName,
      baud: baudLabels[br] || '424 kbps',
      mode: activeMode ? 'Active DEP' : 'Passive DEP',
      wireBytes,
      wireHex: fmtHex(wireBytes),
    };
  } catch (err) {
    await drv.inRelease(tg).catch(() => {});
    throw err;
  }
}

/**
 * Live PN532 NFCIP-1 Target: Advertise LLCP 1.1 (46 66 6D) via TgInitAsTarget and receive an incoming SNEP v1.0 PUT NDEF beam.
 */
export async function receiveSnepNdefOverDep(drv, {
  timeoutMs = 8000,
  getResponseNdef = null,
  shouldStop = () => false,
} = {}) {
  const gt = buildLlcpGeneralBytes({ miux: 120 });
  const mifareParams = new Uint8Array([0x04, 0x00, 0x12, 0x34, 0x56, 0x40]); // SAK 0x40 = ISO 18092 NFC-DEP
  await drv.tgInitAsTarget({
    mode: 0x00,
    mifareParams,
    generalBytes: gt,
    timeoutMs,
  });

  const symmPdu = encodeLlcpPdu({ dsap: 0, ptype: LLCP_PTYPE_SYMM, ssap: 0 });
  const localSap = LLCP_SAP_SNEP;
  let remoteSap = LLCP_DEFAULT_LOCAL_SAP;
  let ns = 0;
  let nr = 0;
  let snepExpectedTotal = 0;
  let snepReqCode = 0;
  const snepChunks = [];
  let collectedLen = 0;
  let fragments = 0;

  while (!shouldStop()) {
    const r = await drv.tgGetData(4000);
    if (r.status !== 0) {
      throw new PN532Error(`LLCP target link closed before SNEP completion (status=0x${r.status.toString(16).toUpperCase().padStart(2, '0')})`, r.status);
    }
    const rx = decodeLlcpPdu(r.data);
    if (!rx) {
      await drv.tgSetData(symmPdu);
      continue;
    }

    if (rx.ptype === LLCP_PTYPE_SYMM || rx.ptype === LLCP_PTYPE_RR) {
      await drv.tgSetData(symmPdu);
      continue;
    }

    if (rx.ptype === LLCP_PTYPE_PAX) {
      await drv.tgSetData(encodeLlcpPdu({ dsap: 0, ptype: LLCP_PTYPE_PAX, ssap: 0, info: new Uint8Array([0x02, 0x02, 0x00, 120]) }));
      continue;
    }

    if (rx.ptype === LLCP_PTYPE_CONNECT) {
      const wantsSnep = rx.dsap === LLCP_SAP_SNEP
        || rx.params?.serviceName === LLCP_SNEP_SERVICE_NAME
        || (rx.dsap === LLCP_SAP_SDP && !rx.params?.serviceName);
      if (!wantsSnep) {
        await drv.tgSetData(encodeLlcpPdu({
          dsap: rx.ssap,
          ptype: LLCP_PTYPE_DM,
          ssap: rx.dsap,
          info: new Uint8Array([0x02]), // No service bound to target SAP
        }));
        continue;
      }
      remoteSap = rx.ssap;
      ns = 0;
      nr = 0;
      snepChunks.length = 0;
      collectedLen = 0;
      snepExpectedTotal = 0;
      fragments = 0;
      const ccInfo = concatBytes(
        new Uint8Array([0x02, 0x02, 0x00, 120]),
        new Uint8Array([0x05, 0x01, 0x04]),
      );
      await drv.tgSetData(encodeLlcpPdu({
        dsap: remoteSap,
        ptype: LLCP_PTYPE_CC,
        ssap: localSap,
        info: ccInfo,
      }));
      continue;
    }

    if (rx.ptype === LLCP_PTYPE_DISC) {
      await drv.tgSetData(encodeLlcpPdu({
        dsap: rx.ssap,
        ptype: LLCP_PTYPE_DM,
        ssap: localSap,
        info: new Uint8Array([0x00]),
      })).catch(() => {});
      throw new PN532Error('Peer disconnected LLCP link before completing SNEP transfer');
    }

    if (rx.ptype === LLCP_PTYPE_I || rx.ptype === LLCP_PTYPE_UI) {
      const isConn = rx.ptype === LLCP_PTYPE_I;
      if (isConn) {
        remoteSap = rx.ssap || remoteSap;
        nr = (rx.ns + 1) & 0x0F;
      }
      if (snepExpectedTotal === 0) {
        const hdr = decodeSnepFrame(rx.info);
        if (!hdr) {
          const rej = encodeSnepFrame(SNEP_RESP_BAD_REQUEST);
          await drv.tgSetData(encodeLlcpPdu({
            dsap: remoteSap,
            ptype: isConn ? LLCP_PTYPE_I : LLCP_PTYPE_UI,
            ssap: localSap,
            ns,
            nr,
            info: rej,
          }));
          throw new PN532Error('Received invalid SNEP header over LLCP');
        }
        if (hdr.version !== SNEP_VERSION_1_0) {
          await drv.tgSetData(encodeLlcpPdu({
            dsap: remoteSap,
            ptype: isConn ? LLCP_PTYPE_I : LLCP_PTYPE_UI,
            ssap: localSap,
            ns,
            nr,
            info: encodeSnepFrame(SNEP_RESP_UNSUPPORTED_VER),
          }));
          throw new PN532Error(`Unsupported peer SNEP version ${hdr.versionStr}`);
        }
        if (hdr.code === SNEP_REQ_GET) {
          if (getResponseNdef && getResponseNdef.length) {
            const respBytes = getResponseNdef instanceof Uint8Array ? getResponseNdef : encodeRecords(getResponseNdef);
            await drv.tgSetData(encodeLlcpPdu({
              dsap: remoteSap,
              ptype: isConn ? LLCP_PTYPE_I : LLCP_PTYPE_UI,
              ssap: localSap,
              ns,
              nr,
              info: encodeSnepFrame(SNEP_RESP_SUCCESS, respBytes),
            }));
            ns = (ns + 1) & 0x0F;
            return {
              mode: 'GET_SERVED',
              ndefBytes: respBytes,
              records: decodeRecords(respBytes),
              wireBytes: buildLlcpSnepPutFrame(respBytes, { dsap: localSap, ssap: remoteSap }),
              fragments: 1,
              remoteSap,
            };
          }
          await drv.tgSetData(encodeLlcpPdu({
            dsap: remoteSap,
            ptype: isConn ? LLCP_PTYPE_I : LLCP_PTYPE_UI,
            ssap: localSap,
            ns,
            nr,
            info: encodeSnepFrame(SNEP_RESP_NOT_IMPLEMENTED),
          }));
          continue;
        }
        if (hdr.code !== SNEP_REQ_PUT) {
          await drv.tgSetData(encodeLlcpPdu({
            dsap: remoteSap,
            ptype: isConn ? LLCP_PTYPE_I : LLCP_PTYPE_UI,
            ssap: localSap,
            ns,
            nr,
            info: encodeSnepFrame(SNEP_RESP_NOT_IMPLEMENTED),
          }));
          throw new PN532Error(`Unsupported SNEP request code ${hdr.codeName}`);
        }
        snepReqCode = hdr.code;
        snepExpectedTotal = 6 + hdr.declaredLength;
        snepChunks.push(new Uint8Array(rx.info));
        collectedLen += rx.info.length;
        fragments = 1;
        if (collectedLen < snepExpectedTotal) {
          await drv.tgSetData(encodeLlcpPdu({
            dsap: remoteSap,
            ptype: LLCP_PTYPE_I,
            ssap: localSap,
            ns,
            nr,
            info: encodeSnepFrame(SNEP_RESP_CONTINUE),
          }));
          ns = (ns + 1) & 0x0F;
          continue;
        }
      } else if (snepReqCode === SNEP_REQ_PUT) {
        snepChunks.push(new Uint8Array(rx.info));
        collectedLen += rx.info.length;
        fragments++;
        if (collectedLen < snepExpectedTotal) {
          await drv.tgSetData(encodeLlcpPdu({
            dsap: remoteSap,
            ptype: LLCP_PTYPE_RR,
            ssap: localSap,
            nr,
          }));
          continue;
        }
      }

      // Full SNEP PUT payload assembled
      const fullSnep = concatBytes(...snepChunks).subarray(0, snepExpectedTotal);
      const ndefBytes = fullSnep.subarray(6, snepExpectedTotal);
      const records = ndefBytes.length ? decodeRecords(ndefBytes) : [];
      await drv.tgSetData(encodeLlcpPdu({
        dsap: remoteSap,
        ptype: isConn ? LLCP_PTYPE_I : LLCP_PTYPE_UI,
        ssap: localSap,
        ns,
        nr,
        info: encodeSnepFrame(SNEP_RESP_SUCCESS),
      }));
      ns = (ns + 1) & 0x0F;
      const wireBytes = buildLlcpSnepPutFrame(ndefBytes, { dsap: localSap, ssap: remoteSap });
      if (drv.log && typeof drv.log.add === 'function') {
        drv.log.add(`SNEP v1.0 Beam RX complete: ${ndefBytes.length}B NDEF (${records.length} record(s), ${fragments} LLCP I-PDU${fragments > 1 ? 's' : ''})`, { level: 'tag', category: 'ndef' });
      }
      return {
        mode: 'PUT_RECEIVED',
        ndefBytes,
        records,
        wireBytes,
        wireHex: fmtHex(wireBytes),
        fragments,
        remoteSap,
      };
    }

    await drv.tgSetData(symmPdu);
  }
  throw new PN532Error('SNEP receiver stopped');
}

/**
 * Deterministic in-memory PN532 NFC-DEP / LLCP 1.1 / SNEP v1.0 peer simulator
 * supporting both Initiator testing (target mode) and Target testing (initiator beam mode),
 * including multi-fragment MIU negotiation and SNEP Continue (0x80) -> Success (0x81).
 */
export class MockSnepPeer {
  constructor({
    miu = 128,
    beamNdefBytes = new Uint8Array(0),
    fragmentPushSize = 0,
  } = {}) {
    this.miu = Math.max(32, Math.min(248, miu));
    this.beamNdefBytes = beamNdefBytes;
    this.fragmentPushSize = fragmentPushSize;
    this.receivedNdefBytes = null;
    this.receivedFragments = 0;
    this.log = { add() {} };
    this._resetState();
  }

  _resetState() {
    this._connected = false;
    this._clientSap = LLCP_DEFAULT_LOCAL_SAP;
    this._serverSap = LLCP_SAP_SNEP;
    this._ns = 0;
    this._nr = 0;
    this._rxExpected = 0;
    this._rxChunks = [];
    this._rxLen = 0;
    this._txStage = 'connect';
    this._txFrags = [];
    this._txFragIdx = 0;
  }

  async inJumpForDEP() {
    this._resetState();
    const nfcid3 = new Uint8Array([0x01, 0xFE, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A]);
    const hdr = new Uint8Array([0x00, 0x01, ...nfcid3, 0x00, 0x00, 0x00, 0x0E, 0x32]);
    const gt = buildLlcpGeneralBytes({ miux: Math.max(0, this.miu - 128) });
    return concatBytes(hdr, gt);
  }

  async inDataExchange(_tg, txBytes) {
    const rx = decodeLlcpPdu(txBytes);
    if (!rx) return { status: 0x00, data: encodeLlcpPdu({ ptype: LLCP_PTYPE_SYMM }) };

    if (rx.ptype === LLCP_PTYPE_CONNECT) {
      this._connected = true;
      this._clientSap = rx.ssap;
      const miux = Math.max(0, this.miu - 128);
      const ccInfo = new Uint8Array([0x02, 0x02, (miux >>> 8) & 0x07, miux & 0xFF, 0x05, 0x01, 0x04]);
      return {
        status: 0x00,
        data: encodeLlcpPdu({ dsap: this._clientSap, ptype: LLCP_PTYPE_CC, ssap: this._serverSap, info: ccInfo }),
      };
    }

    if (rx.ptype === LLCP_PTYPE_I) {
      this._nr = (rx.ns + 1) & 0x0F;
      if (this._rxExpected === 0) {
        const hdr = decodeSnepFrame(rx.info);
        if (!hdr || hdr.code !== SNEP_REQ_PUT) {
          const errPdu = encodeLlcpPdu({
            dsap: this._clientSap, ptype: LLCP_PTYPE_I, ssap: this._serverSap,
            ns: this._ns++, nr: this._nr, info: encodeSnepFrame(SNEP_RESP_BAD_REQUEST),
          });
          return { status: 0x00, data: errPdu };
        }
        this._rxExpected = 6 + hdr.declaredLength;
        this._rxChunks = [new Uint8Array(rx.info)];
        this._rxLen = rx.info.length;
        this.receivedFragments = 1;
        if (this._rxLen < this._rxExpected) {
          const cont = encodeLlcpPdu({
            dsap: this._clientSap, ptype: LLCP_PTYPE_I, ssap: this._serverSap,
            ns: this._ns, nr: this._nr, info: encodeSnepFrame(SNEP_RESP_CONTINUE),
          });
          this._ns = (this._ns + 1) & 0x0F;
          return { status: 0x00, data: cont };
        }
      } else {
        this._rxChunks.push(new Uint8Array(rx.info));
        this._rxLen += rx.info.length;
        this.receivedFragments++;
        if (this._rxLen < this._rxExpected) {
          return {
            status: 0x00,
            data: encodeLlcpPdu({ dsap: this._clientSap, ptype: LLCP_PTYPE_RR, ssap: this._serverSap, nr: this._nr }),
          };
        }
      }

      const full = concatBytes(...this._rxChunks).subarray(0, this._rxExpected);
      this.receivedNdefBytes = full.subarray(6, this._rxExpected);
      const ok = encodeLlcpPdu({
        dsap: this._clientSap, ptype: LLCP_PTYPE_I, ssap: this._serverSap,
        ns: this._ns, nr: this._nr, info: encodeSnepFrame(SNEP_RESP_SUCCESS),
      });
      this._ns = (this._ns + 1) & 0x0F;
      return { status: 0x00, data: ok };
    }

    if (rx.ptype === LLCP_PTYPE_RR) {
      return { status: 0x00, data: encodeLlcpPdu({ ptype: LLCP_PTYPE_SYMM }) };
    }

    if (rx.ptype === LLCP_PTYPE_DISC) {
      this._connected = false;
      return {
        status: 0x00,
        data: encodeLlcpPdu({ dsap: rx.ssap, ptype: LLCP_PTYPE_DM, ssap: this._serverSap, info: new Uint8Array([0x00]) }),
      };
    }

    return { status: 0x00, data: encodeLlcpPdu({ ptype: LLCP_PTYPE_SYMM }) };
  }

  async inRelease() {
    return 0;
  }

  // Target-mode simulation (drives receiveSnepNdefOverDep as a virtual beaming phone)
  async tgInitAsTarget() {
    this._resetState();
    const snepPut = encodeSnepFrame(SNEP_REQ_PUT, this.beamNdefBytes);
    const fSz = this.fragmentPushSize > 0 ? this.fragmentPushSize : snepPut.length;
    this._txFrags = [];
    for (let off = 0; off < snepPut.length; off += fSz) {
      this._txFrags.push(snepPut.subarray(off, Math.min(off + fSz, snepPut.length)));
    }
    this._txStage = 'connect';
    this._txFragIdx = 0;
    return { mode: 0x02, initiatorCmd: new Uint8Array(0) };
  }

  async tgGetData() {
    if (this._txStage === 'connect') {
      return {
        status: 0x00,
        data: encodeLlcpPdu({ dsap: LLCP_SAP_SNEP, ptype: LLCP_PTYPE_CONNECT, ssap: this._clientSap }),
      };
    }
    if (this._txStage === 'send_frag') {
      const chunk = this._txFrags[this._txFragIdx];
      const pdu = encodeLlcpPdu({
        dsap: this._serverSap, ptype: LLCP_PTYPE_I, ssap: this._clientSap,
        ns: this._ns, nr: this._nr, info: chunk,
      });
      this._ns = (this._ns + 1) & 0x0F;
      return { status: 0x00, data: pdu };
    }
    return { status: 0x00, data: encodeLlcpPdu({ ptype: LLCP_PTYPE_SYMM }) };
  }

  async tgSetData(txBytes) {
    const rx = decodeLlcpPdu(txBytes);
    if (!rx) return 0;
    if (rx.ptype === LLCP_PTYPE_CC) {
      this._serverSap = rx.ssap || LLCP_SAP_SNEP;
      this._txStage = 'send_frag';
      this._txFragIdx = 0;
      return 0;
    }
    if (rx.ptype === LLCP_PTYPE_I) {
      this._nr = (rx.ns + 1) & 0x0F;
      const sn = decodeSnepFrame(rx.info);
      if (sn && sn.code === SNEP_RESP_CONTINUE) {
        this._txFragIdx++;
        this._txStage = 'send_frag';
      } else if (sn && sn.code === SNEP_RESP_SUCCESS) {
        this._txStage = 'done';
      }
      return 0;
    }
    if (rx.ptype === LLCP_PTYPE_RR && this._txFragIdx + 1 < this._txFrags.length) {
      this._txFragIdx++;
      this._txStage = 'send_frag';
    }
    return 0;
  }
}
