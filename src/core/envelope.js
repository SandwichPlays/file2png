import { bytesEqual, hexFromBytes, Sha256 } from './checksums.js';
import { ChunkedSha256, decryptBytes, deriveAesKey, encryptBytes, encryptChunk, sha256 } from './crypto.js';
import { shouldCompress, zlibCompressNative, zlibDecompressNative } from './deflate.js';

export const MAGIC_F2PE = new Uint8Array([0x46, 0x32, 0x50, 0x45]); // "F2PE"
export const ENVELOPE_VERSION = 0x01;
export const ENVELOPE_VERSION_V2 = 0x02;
export const FLAG_ENCRYPTED = 0x01;
export const FLAG_INNER_ZLIB = 0x02;
export const FLAG_CHUNKED_SHA256 = 0x04;
export const HEADER_LEN = 12;
export const SHA256_LEN = 32;
export const ENC_CHUNK_SIZE = 4 * 1024 * 1024;
const ENCRYPT_OVERHEAD = 16 + 12 + 16; // salt + iv + GCM tag

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: false });

export function sanitizeFileName(rawName) {
    if (typeof rawName !== 'string') return 'decoded.bin';
    const parts = rawName.split(/[/\\]+/).filter(Boolean);
    const base = parts.length > 0 ? parts[parts.length - 1] : '';
    let clean = '';
    for (let i = 0; i < base.length; i++) {
        const code = base.charCodeAt(i);
        if (code >= 0x20 && code !== 0x7f) {
            clean += base[i];
        }
    }
    clean = clean.trim();
    if (!clean || clean === '.' || clean === '..') return 'decoded.bin';
    return clean;
}

export function writeUint48BE(view, offset, value) {
    const hi = Math.floor(value / 0x100000000);
    const lo = value >>> 0;
    view.setUint16(offset, hi, false);
    view.setUint32(offset + 2, lo, false);
}

export function readUint48BE(view, offset) {
    const hi = view.getUint16(offset, false);
    const lo = view.getUint32(offset + 2, false);
    return hi * 0x100000000 + lo;
}

export function encodeUtf8Bounded(name, maxBytes = 65535) {
    let encoded = TEXT_ENCODER.encode(name);
    if (encoded.length <= maxBytes) return encoded;
    let trimmed = name;
    while (encoded.length > maxBytes && trimmed.length > 1) {
        trimmed = trimmed.slice(0, Math.floor((trimmed.length * maxBytes) / encoded.length));
        encoded = TEXT_ENCODER.encode(trimmed);
    }
    return encoded.subarray(0, maxBytes);
}

export function inspectEnvelopeHeader(bytes) {
    if (!bytes || bytes.length < HEADER_LEN) return null;
    for (let i = 0; i < 4; i++) {
        if (bytes[i] !== MAGIC_F2PE[i]) return null;
    }
    const version = bytes[4];
    const flags = bytes[5];
    if (
        (version !== ENVELOPE_VERSION && version !== ENVELOPE_VERSION_V2) ||
        (flags & ~(FLAG_ENCRYPTED | FLAG_INNER_ZLIB | FLAG_CHUNKED_SHA256)) !== 0
    ) {
        return null;
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const bodyLen = readUint48BE(view, 6);
    return {
        version,
        flags,
        encrypted: (flags & FLAG_ENCRYPTED) !== 0,
        compressed: (flags & FLAG_INNER_ZLIB) !== 0,
        chunkedSha256: (flags & FLAG_CHUNKED_SHA256) !== 0,
        bodyLen,
        totalLen: HEADER_LEN + bodyLen,
    };
}

export async function packEnvelope({
    fileName,
    rawBytes,
    compressMode = 'auto',
    password = '',
    allowInnerCompression = true,
}) {
    const safeName = sanitizeFileName(fileName);
    const nameBytes = encodeUtf8Bounded(safeName, 65535);
    const digest = await sha256(rawBytes);

    const useInnerZlib = allowInnerCompression && (await shouldCompress(rawBytes, compressMode));
    const payload = useInnerZlib ? await zlibCompressNative(rawBytes) : rawBytes;

    // Inner block: [nameLen u16][nameBytes][origSize u48][sha256 32B][payload]
    const innerLen = 2 + nameBytes.length + 6 + SHA256_LEN + payload.length;
    const inner = new Uint8Array(innerLen);
    const iv = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
    iv.setUint16(0, nameBytes.length, false);
    inner.set(nameBytes, 2);
    writeUint48BE(iv, 2 + nameBytes.length, rawBytes.length);
    inner.set(digest, 2 + nameBytes.length + 6);
    inner.set(payload, 2 + nameBytes.length + 6 + SHA256_LEN);

    const hasPassword = typeof password === 'string' && password.length > 0;
    const flags = (hasPassword ? FLAG_ENCRYPTED : 0) | (useInnerZlib ? FLAG_INNER_ZLIB : 0);
    const bodyLen = hasPassword ? inner.length + ENCRYPT_OVERHEAD : inner.length;

    const header = new Uint8Array(HEADER_LEN);
    header.set(MAGIC_F2PE, 0);
    header[4] = ENVELOPE_VERSION;
    header[5] = flags;
    const hv = new DataView(header.buffer, header.byteOffset, header.byteLength);
    writeUint48BE(hv, 6, bodyLen);

    const body = hasPassword ? await encryptBytes(inner, password, header) : inner;
    if (body.length !== bodyLen) {
        throw new Error('Internal envelope length mismatch.');
    }

    const envelopeBytes = new Uint8Array(HEADER_LEN + body.length);
    envelopeBytes.set(header, 0);
    envelopeBytes.set(body, HEADER_LEN);

    return {
        envelopeBytes,
        sha256: hexFromBytes(digest),
        encrypted: hasPassword,
        compressed: useInnerZlib,
    };
}

export async function unpackEnvelope(bytes, { password = '' } = {}) {
    const info = inspectEnvelopeHeader(bytes);
    if (!info) {
        throw new Error('Invalid File2PNG envelope header.');
    }
    if (bytes.length < info.totalLen) {
        throw new Error(`Truncated File2PNG envelope (expected ${info.totalLen} bytes, got ${bytes.length}).`);
    }

    const header = bytes.subarray(0, HEADER_LEN);
    const body = bytes.subarray(HEADER_LEN, info.totalLen);
    const inner = info.encrypted ? await decryptBytes(body, password, header) : body;

    if (inner.length < 2 + 6 + SHA256_LEN) {
        throw new Error('Corrupted File2PNG inner metadata.');
    }

    const iv = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
    const nameLen = iv.getUint16(0, false);
    const minLen = 2 + nameLen + 6 + SHA256_LEN;
    if (nameLen === 0 || inner.length < minLen) {
        throw new Error('Corrupted File2PNG filename metadata.');
    }

    const fileName = sanitizeFileName(TEXT_DECODER.decode(inner.subarray(2, 2 + nameLen)));
    const origSize = readUint48BE(iv, 2 + nameLen);
    const expectedSha = inner.subarray(2 + nameLen + 6, minLen);
    const payload = inner.subarray(minLen);

    const restored = info.compressed ? await zlibDecompressNative(payload) : payload.slice();
    if (restored.length !== origSize) {
        throw new Error(`Size verification failed (expected ${origSize} bytes, got ${restored.length}).`);
    }

    const actualSha = await sha256(restored);
    if (!bytesEqual(actualSha, expectedSha)) {
        throw new Error('Integrity check failed: SHA-256 mismatch.');
    }

    return {
        fileName,
        bytes: restored,
        sha256: hexFromBytes(actualSha),
        encrypted: info.encrypted,
        compressed: info.compressed,
        originalSize: origSize,
    };
}

export function computeV2EnvelopeLayout({ fileName, origSize, encrypted, chunkedSha256 = true }) {
    const safeName = sanitizeFileName(fileName);
    const nameBytes = encodeUtf8Bounded(safeName, 65535);
    const metaPlainLen = 2 + nameBytes.length + 6;
    const numDataChunks = origSize === 0 ? 0 : Math.ceil(origSize / ENC_CHUNK_SIZE);

    const bodyLen = encrypted
        ? 16 + 12 + 4 + 4 + (metaPlainLen + 16) + (origSize + numDataChunks * 16) + (SHA256_LEN + 16)
        : metaPlainLen + origSize + SHA256_LEN;

    const header = new Uint8Array(HEADER_LEN);
    header.set(MAGIC_F2PE, 0);
    header[4] = ENVELOPE_VERSION_V2;
    header[5] = (encrypted ? FLAG_ENCRYPTED : 0) | (chunkedSha256 ? FLAG_CHUNKED_SHA256 : 0);
    const hv = new DataView(header.buffer, header.byteOffset, header.byteLength);
    writeUint48BE(hv, 6, bodyLen);

    return {
        safeName,
        nameBytes,
        header,
        bodyLen,
        totalLen: HEADER_LEN + bodyLen,
        metaPlainLen,
        numDataChunks,
        encrypted: Boolean(encrypted),
        chunkedSha256: Boolean(chunkedSha256),
        origSize,
    };
}

export function createV2EnvelopeStream({
    file,
    fileName,
    password = '',
    chunkedSha256 = true,
    onReadProgress,
    onSha256,
}) {
    const encrypted = typeof password === 'string' && password.length > 0;
    const origSize = file.size ?? 0;
    const layout = computeV2EnvelopeLayout({
        fileName: fileName ?? file.name,
        origSize,
        encrypted,
        chunkedSha256,
    });

    const metaPlain = new Uint8Array(layout.metaPlainLen);
    const mv = new DataView(metaPlain.buffer);
    mv.setUint16(0, layout.nameBytes.length, false);
    metaPlain.set(layout.nameBytes, 2);
    writeUint48BE(mv, 2 + layout.nameBytes.length, origSize);

    const useChunkedHash = Boolean(chunkedSha256);
    const hasher = useChunkedHash ? new ChunkedSha256() : new Sha256();
    let readPos = 0;

    const readNextChunk = async () => {
        if (readPos >= origSize) return null;
        const end = Math.min(origSize, readPos + ENC_CHUNK_SIZE);
        const expected = end - readPos;
        const ab = await file.slice(readPos, end).arrayBuffer();
        const chunk = new Uint8Array(ab);
        if (chunk.length !== expected) {
            throw new Error(`File size changed while reading (expected ${origSize} B, got ${readPos + chunk.length} B).`);
        }
        readPos = end;
        return chunk;
    };

    if (!encrypted) {
        let sentHeader = false;
        let finished = false;

        const stream = new ReadableStream({
            async pull(controller) {
                try {
                    if (!sentHeader) {
                        sentHeader = true;
                        controller.enqueue(layout.header);
                        controller.enqueue(metaPlain);
                        return;
                    }
                    if (finished) {
                        controller.close();
                        return;
                    }
                    const chunk = await readNextChunk();
                    if (!chunk) {
                        const digest = useChunkedHash ? await hasher.digest() : hasher.digest();
                        onSha256?.(hexFromBytes(digest));
                        finished = true;
                        controller.enqueue(digest);
                        controller.close();
                        return;
                    }
                    if (useChunkedHash) {
                        await hasher.update(chunk, true);
                    } else {
                        hasher.update(chunk);
                    }
                    onReadProgress?.(readPos, origSize);
                    controller.enqueue(chunk);
                } catch (err) {
                    controller.error(err);
                }
            },
        });

        return { layout, stream };
    }

    // Encrypted streaming v2
    let key = null;
    let baseNonce = null;
    let initDone = false;
    let chunkIdx = 0;
    let finished = false;

    const stream = new ReadableStream({
        async pull(controller) {
            try {
                if (!initDone) {
                    if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
                        throw new Error('Encryption requires Web Crypto API (HTTPS or localhost).');
                    }
                    const salt = new Uint8Array(16);
                    baseNonce = new Uint8Array(12);
                    globalThis.crypto.getRandomValues(salt);
                    globalThis.crypto.getRandomValues(baseNonce);
                    key = await deriveAesKey(password, salt, 'encrypt');

                    const metaCipher = await encryptChunk(key, baseNonce, 0, false, layout.header, metaPlain);
                    const prefix = new Uint8Array(36);
                    prefix.set(salt, 0);
                    prefix.set(baseNonce, 16);
                    const pv = new DataView(prefix.buffer);
                    pv.setUint32(28, ENC_CHUNK_SIZE, false);
                    pv.setUint32(32, metaCipher.length, false);

                    initDone = true;
                    controller.enqueue(layout.header);
                    controller.enqueue(prefix);
                    controller.enqueue(metaCipher);
                    return;
                }

                if (finished) {
                    controller.close();
                    return;
                }

                const chunk = await readNextChunk();
                if (!chunk) {
                    const digest = useChunkedHash ? await hasher.digest() : hasher.digest();
                    onSha256?.(hexFromBytes(digest));
                    const trailerCipher = await encryptChunk(key, baseNonce, chunkIdx + 1, true, layout.header, digest);
                    finished = true;
                    controller.enqueue(trailerCipher);
                    controller.close();
                    return;
                }

                chunkIdx++;
                let cipher;
                if (useChunkedHash) {
                    [, cipher] = await Promise.all([
                        hasher.update(chunk, true),
                        encryptChunk(key, baseNonce, chunkIdx, false, layout.header, chunk),
                    ]);
                } else {
                    hasher.update(chunk);
                    cipher = await encryptChunk(key, baseNonce, chunkIdx, false, layout.header, chunk);
                }
                onReadProgress?.(readPos, origSize);
                controller.enqueue(cipher);
            } catch (err) {
                controller.error(err);
            }
        },
    });

    return { layout, stream };
}
