import { adler32Update } from './checksums.js';

const MAX_STORE_BLOCK = 65535;
const STREAM_WRITE_CHUNK = 512 * 1024;
const SAMPLE_SIZE = 32 * 1024;
const AUTO_COMPRESS_THRESHOLD = 0.92;

function concatUint8Arrays(chunks, totalLength) {
    const out = new Uint8Array(totalLength);
    let offset = 0;
    for (let i = 0; i < chunks.length; i++) {
        out.set(chunks[i], offset);
        offset += chunks[i].length;
    }
    return out;
}

async function pumpTransformStream(transform, inputBytes) {
    const writer = transform.writable.getWriter();
    const reader = transform.readable.getReader();

    const producer = (async () => {
        try {
            for (let offset = 0; offset < inputBytes.length; offset += STREAM_WRITE_CHUNK) {
                const end = Math.min(inputBytes.length, offset + STREAM_WRITE_CHUNK);
                await writer.write(inputBytes.subarray(offset, end));
            }
            await writer.close();
        } catch (err) {
            await writer.abort(err).catch(() => {});
            throw err;
        }
    })();

    const consumer = (async () => {
        const chunks = [];
        let total = 0;
        while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            chunks.push(value);
            total += value.length;
        }
        return concatUint8Arrays(chunks, total);
    })();

    const [, result] = await Promise.all([producer, consumer]);
    return result;
}

export function zlibCompressStore(rawBytes) {
    const len = rawBytes.length;
    const blockCount = len === 0 ? 1 : Math.ceil(len / MAX_STORE_BLOCK);
    const totalOut = 2 + blockCount * 5 + len + 4;
    const out = new Uint8Array(totalOut);

    // Zlib header: CMF=0x78 (32K deflate), FLG=0x01 (0x7801 % 31 === 0)
    out[0] = 0x78;
    out[1] = 0x01;

    let outPos = 2;
    if (len === 0) {
        out[outPos++] = 0x01; // BFINAL=1, BTYPE=00
        out[outPos++] = 0x00;
        out[outPos++] = 0x00;
        out[outPos++] = 0xff;
        out[outPos++] = 0xff;
    } else {
        let inPos = 0;
        while (inPos < len) {
            const blockLen = Math.min(MAX_STORE_BLOCK, len - inPos);
            const isLast = inPos + blockLen >= len;
            const nlen = (~blockLen) & 0xffff;

            out[outPos++] = isLast ? 0x01 : 0x00;
            out[outPos++] = blockLen & 0xff;
            out[outPos++] = (blockLen >>> 8) & 0xff;
            out[outPos++] = nlen & 0xff;
            out[outPos++] = (nlen >>> 8) & 0xff;

            out.set(rawBytes.subarray(inPos, inPos + blockLen), outPos);
            outPos += blockLen;
            inPos += blockLen;
        }
    }

    const adler = adler32Update(rawBytes);
    out[outPos++] = (adler >>> 24) & 0xff;
    out[outPos++] = (adler >>> 16) & 0xff;
    out[outPos++] = (adler >>> 8) & 0xff;
    out[outPos++] = adler & 0xff;

    return out;
}

export async function zlibCompressNative(rawBytes) {
    return pumpTransformStream(new CompressionStream('deflate'), rawBytes);
}

export function zlibDecompressStoreFast(zlibBytes) {
    const len = zlibBytes.length;
    if (len < 11) return null;

    const cmf = zlibBytes[0];
    const flg = zlibBytes[1];
    if ((cmf & 0x0f) !== 8 || (cmf >>> 4) > 7 || (((cmf << 8) | flg) % 31) !== 0 || (flg & 0x20) !== 0) {
        return null;
    }

    const limit = len - 4;
    let pos = 2;
    let totalOut = 0;

    while (true) {
        if (pos + 5 > limit) return null;
        const b0 = zlibBytes[pos];
        if ((b0 & 0x06) !== 0) return null;
        const blockLen = zlibBytes[pos + 1] | (zlibBytes[pos + 2] << 8);
        const nlen = zlibBytes[pos + 3] | (zlibBytes[pos + 4] << 8);
        if (((blockLen ^ nlen) & 0xffff) !== 0xffff || pos + 5 + blockLen > limit) {
            return null;
        }
        pos += 5 + blockLen;
        totalOut += blockLen;
        if (b0 & 1) break;
    }

    if (pos !== limit) return null;

    const out = new Uint8Array(totalOut);
    pos = 2;
    let outPos = 0;
    let adler = 1;

    while (true) {
        const b0 = zlibBytes[pos];
        const blockLen = zlibBytes[pos + 1] | (zlibBytes[pos + 2] << 8);
        if (blockLen > 0) {
            const part = zlibBytes.subarray(pos + 5, pos + 5 + blockLen);
            out.set(part, outPos);
            adler = adler32Update(part, adler);
            outPos += blockLen;
        }
        pos += 5 + blockLen;
        if (b0 & 1) break;
    }

    const expectedAdler = (
        (zlibBytes[limit] << 24) |
        (zlibBytes[limit + 1] << 16) |
        (zlibBytes[limit + 2] << 8) |
        zlibBytes[limit + 3]
    ) >>> 0;
    if (adler !== expectedAdler) {
        throw new Error('Corrupted zlib stream: Adler-32 checksum mismatch.');
    }

    return out;
}

export async function zlibDecompressNative(zlibBytes) {
    return pumpTransformStream(new DecompressionStream('deflate'), zlibBytes);
}

export async function shouldCompress(bytes, mode = 'auto') {
    if (mode === 'fast') return false;
    if (mode === 'compact') return true;
    if (bytes.length < 128) return false;

    const sample = bytes.length <= SAMPLE_SIZE ? bytes : bytes.subarray(0, SAMPLE_SIZE);
    const compressed = await zlibCompressNative(sample);
    return compressed.length < sample.length * AUTO_COMPRESS_THRESHOLD;
}
