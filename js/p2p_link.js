// Field532 2-Unit PN532-to-PN532 Air-Gapped 13.56 MHz Link (ISO 18092 NFC-DEP)
// - Air-Gapped File Transfer (ISO 18092 NFC-DEP) at 106 / 212 / 424 kbps with CRC-32 + optional AES-128 encryption
// - Air-Gapped Encrypted Chat over NFC-DEP
// - Unit-to-Unit RF Link & Latency Benchmarker (PING/PONG)
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, concatBytes, equalBytes, parseHex } from './constants.js';
import { PN532Error } from './pn532.js';
import { aes128CbcEncrypt, aes128CbcDecrypt, aes128Cmac, sha256Bytes, sha256Hex } from './crypto_extra.js';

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
