import { crc8 } from './checksums.js';
import { inspectEnvelopeHeader } from './envelope.js';

export const STEGO_PREAMBLE_PIXELS = 16; // 16 pixels * 3 RGB channels * 1 bit = 48 bits = 6 bytes
const PREAMBLE_BYTES = 6;
const MAGIC_F2PS = new Uint8Array([0x46, 0x32, 0x50, 0x53]); // "F2PS"
const STEGO_VERSION = 1;

export function maxStegoCapacity(width, height, bpc) {
    const usablePixels = Math.max(0, width * height - STEGO_PREAMBLE_PIXELS);
    return Math.floor((usablePixels * 3 * bpc) / 8);
}

export function chooseBestBpc(width, height, byteLength) {
    for (let bpc = 1; bpc <= 4; bpc++) {
        if (byteLength <= maxStegoCapacity(width, height, bpc)) {
            return bpc;
        }
    }
    return null;
}

function writeBitsRgb(pixels, channels, startPixel, data, bpc) {
    const len = data.length;
    let i = 0;
    let pixelIdx = startPixel;

    if (bpc === 4) {
        let p = pixelIdx * channels;
        const limit = len - 2;
        while (i < limit) {
            const b0 = data[i];
            const b1 = data[i + 1];
            const b2 = data[i + 2];
            const p2 = p + channels;
            pixels[p] = (pixels[p] & 0xf0) | (b0 >>> 4);
            pixels[p + 1] = (pixels[p + 1] & 0xf0) | (b0 & 0x0f);
            pixels[p + 2] = (pixels[p + 2] & 0xf0) | (b1 >>> 4);
            pixels[p2] = (pixels[p2] & 0xf0) | (b1 & 0x0f);
            pixels[p2 + 1] = (pixels[p2 + 1] & 0xf0) | (b2 >>> 4);
            pixels[p2 + 2] = (pixels[p2 + 2] & 0xf0) | (b2 & 0x0f);
            i += 3;
            pixelIdx += 2;
            p = p2 + channels;
        }
    } else if (bpc === 2) {
        let p = pixelIdx * channels;
        const step2 = channels * 2;
        const step3 = channels * 3;
        const step4 = channels * 4;
        const limit = len - 2;
        while (i < limit) {
            const b0 = data[i];
            const b1 = data[i + 1];
            const b2 = data[i + 2];
            const p1 = p + channels;
            const p2 = p + step2;
            const p3 = p + step3;
            pixels[p] = (pixels[p] & 0xfc) | (b0 >>> 6);
            pixels[p + 1] = (pixels[p + 1] & 0xfc) | ((b0 >>> 4) & 3);
            pixels[p + 2] = (pixels[p + 2] & 0xfc) | ((b0 >>> 2) & 3);
            pixels[p1] = (pixels[p1] & 0xfc) | (b0 & 3);
            pixels[p1 + 1] = (pixels[p1 + 1] & 0xfc) | (b1 >>> 6);
            pixels[p1 + 2] = (pixels[p1 + 2] & 0xfc) | ((b1 >>> 4) & 3);
            pixels[p2] = (pixels[p2] & 0xfc) | ((b1 >>> 2) & 3);
            pixels[p2 + 1] = (pixels[p2 + 1] & 0xfc) | (b1 & 3);
            pixels[p2 + 2] = (pixels[p2 + 2] & 0xfc) | (b2 >>> 6);
            pixels[p3] = (pixels[p3] & 0xfc) | ((b2 >>> 4) & 3);
            pixels[p3 + 1] = (pixels[p3 + 1] & 0xfc) | ((b2 >>> 2) & 3);
            pixels[p3 + 2] = (pixels[p3 + 2] & 0xfc) | (b2 & 3);
            i += 3;
            pixelIdx += 4;
            p += step4;
        }
    } else if (bpc === 1) {
        let p = pixelIdx * channels;
        const step2 = channels * 2;
        const step3 = channels * 3;
        const step4 = channels * 4;
        const step5 = channels * 5;
        const step6 = channels * 6;
        const step7 = channels * 7;
        const step8 = channels * 8;
        const limit = len - 2;
        while (i < limit) {
            const b0 = data[i];
            const b1 = data[i + 1];
            const b2 = data[i + 2];
            const p1 = p + channels;
            const p2 = p + step2;
            const p3 = p + step3;
            const p4 = p + step4;
            const p5 = p + step5;
            const p6 = p + step6;
            const p7 = p + step7;
            pixels[p] = (pixels[p] & 0xfe) | (b0 >>> 7);
            pixels[p + 1] = (pixels[p + 1] & 0xfe) | ((b0 >>> 6) & 1);
            pixels[p + 2] = (pixels[p + 2] & 0xfe) | ((b0 >>> 5) & 1);
            pixels[p1] = (pixels[p1] & 0xfe) | ((b0 >>> 4) & 1);
            pixels[p1 + 1] = (pixels[p1 + 1] & 0xfe) | ((b0 >>> 3) & 1);
            pixels[p1 + 2] = (pixels[p1 + 2] & 0xfe) | ((b0 >>> 2) & 1);
            pixels[p2] = (pixels[p2] & 0xfe) | ((b0 >>> 1) & 1);
            pixels[p2 + 1] = (pixels[p2 + 1] & 0xfe) | (b0 & 1);
            pixels[p2 + 2] = (pixels[p2 + 2] & 0xfe) | (b1 >>> 7);
            pixels[p3] = (pixels[p3] & 0xfe) | ((b1 >>> 6) & 1);
            pixels[p3 + 1] = (pixels[p3 + 1] & 0xfe) | ((b1 >>> 5) & 1);
            pixels[p3 + 2] = (pixels[p3 + 2] & 0xfe) | ((b1 >>> 4) & 1);
            pixels[p4] = (pixels[p4] & 0xfe) | ((b1 >>> 3) & 1);
            pixels[p4 + 1] = (pixels[p4 + 1] & 0xfe) | ((b1 >>> 2) & 1);
            pixels[p4 + 2] = (pixels[p4 + 2] & 0xfe) | ((b1 >>> 1) & 1);
            pixels[p5] = (pixels[p5] & 0xfe) | (b1 & 1);
            pixels[p5 + 1] = (pixels[p5 + 1] & 0xfe) | (b2 >>> 7);
            pixels[p5 + 2] = (pixels[p5 + 2] & 0xfe) | ((b2 >>> 6) & 1);
            pixels[p6] = (pixels[p6] & 0xfe) | ((b2 >>> 5) & 1);
            pixels[p6 + 1] = (pixels[p6 + 1] & 0xfe) | ((b2 >>> 4) & 1);
            pixels[p6 + 2] = (pixels[p6 + 2] & 0xfe) | ((b2 >>> 3) & 1);
            pixels[p7] = (pixels[p7] & 0xfe) | ((b2 >>> 2) & 1);
            pixels[p7 + 1] = (pixels[p7 + 1] & 0xfe) | ((b2 >>> 1) & 1);
            pixels[p7 + 2] = (pixels[p7 + 2] & 0xfe) | (b2 & 1);
            i += 3;
            pixelIdx += 8;
            p += step8;
        }
    } else if (bpc === 3) {
        let p = pixelIdx * channels;
        const step2 = channels * 2;
        const step3 = channels * 3;
        const step4 = channels * 4;
        const step5 = channels * 5;
        const step6 = channels * 6;
        const step7 = channels * 7;
        const step8 = channels * 8;
        const limit = len - 8;
        while (i < limit) {
            const w0 = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
            const w1 = (data[i + 3] << 16) | (data[i + 4] << 8) | data[i + 5];
            const w2 = (data[i + 6] << 16) | (data[i + 7] << 8) | data[i + 8];
            const p1 = p + channels;
            const p2 = p + step2;
            const p3 = p + step3;
            const p4 = p + step4;
            const p5 = p + step5;
            const p6 = p + step6;
            const p7 = p + step7;
            pixels[p] = (pixels[p] & 0xf8) | ((w0 >>> 21) & 7);
            pixels[p + 1] = (pixels[p + 1] & 0xf8) | ((w0 >>> 18) & 7);
            pixels[p + 2] = (pixels[p + 2] & 0xf8) | ((w0 >>> 15) & 7);
            pixels[p1] = (pixels[p1] & 0xf8) | ((w0 >>> 12) & 7);
            pixels[p1 + 1] = (pixels[p1 + 1] & 0xf8) | ((w0 >>> 9) & 7);
            pixels[p1 + 2] = (pixels[p1 + 2] & 0xf8) | ((w0 >>> 6) & 7);
            pixels[p2] = (pixels[p2] & 0xf8) | ((w0 >>> 3) & 7);
            pixels[p2 + 1] = (pixels[p2 + 1] & 0xf8) | (w0 & 7);
            pixels[p2 + 2] = (pixels[p2 + 2] & 0xf8) | ((w1 >>> 21) & 7);
            pixels[p3] = (pixels[p3] & 0xf8) | ((w1 >>> 18) & 7);
            pixels[p3 + 1] = (pixels[p3 + 1] & 0xf8) | ((w1 >>> 15) & 7);
            pixels[p3 + 2] = (pixels[p3 + 2] & 0xf8) | ((w1 >>> 12) & 7);
            pixels[p4] = (pixels[p4] & 0xf8) | ((w1 >>> 9) & 7);
            pixels[p4 + 1] = (pixels[p4 + 1] & 0xf8) | ((w1 >>> 6) & 7);
            pixels[p4 + 2] = (pixels[p4 + 2] & 0xf8) | ((w1 >>> 3) & 7);
            pixels[p5] = (pixels[p5] & 0xf8) | (w1 & 7);
            pixels[p5 + 1] = (pixels[p5 + 1] & 0xf8) | ((w2 >>> 21) & 7);
            pixels[p5 + 2] = (pixels[p5 + 2] & 0xf8) | ((w2 >>> 18) & 7);
            pixels[p6] = (pixels[p6] & 0xf8) | ((w2 >>> 15) & 7);
            pixels[p6 + 1] = (pixels[p6 + 1] & 0xf8) | ((w2 >>> 12) & 7);
            pixels[p6 + 2] = (pixels[p6 + 2] & 0xf8) | ((w2 >>> 9) & 7);
            pixels[p7] = (pixels[p7] & 0xf8) | ((w2 >>> 6) & 7);
            pixels[p7 + 1] = (pixels[p7 + 1] & 0xf8) | ((w2 >>> 3) & 7);
            pixels[p7 + 2] = (pixels[p7 + 2] & 0xf8) | (w2 & 7);
            i += 9;
            pixelIdx += 8;
            p += step8;
        }
    }

    const lowMask = (1 << bpc) - 1;
    const clearMask = (~lowMask) & 0xff;
    let ch = 0;
    let bitBuf = 0;
    let bitCount = 0;

    for (; i < len; i++) {
        bitBuf = (bitBuf << 8) | data[i];
        bitCount += 8;

        while (bitCount >= bpc) {
            bitCount -= bpc;
            const val = (bitBuf >>> bitCount) & lowMask;
            bitBuf &= (1 << bitCount) - 1;

            const offset = pixelIdx * channels + ch;
            pixels[offset] = (pixels[offset] & clearMask) | val;

            ch++;
            if (ch === 3) {
                ch = 0;
                pixelIdx++;
            }
        }
    }

    if (bitCount > 0) {
        const val = (bitBuf << (bpc - bitCount)) & lowMask;
        const offset = pixelIdx * channels + ch;
        pixels[offset] = (pixels[offset] & clearMask) | val;
    }
}

function readBitsRgb(pixels, channels, startPixel, byteCount, bpc) {
    const out = new Uint8Array(byteCount);
    let outPos = 0;
    let pixelIdx = startPixel;

    if (bpc === 4) {
        let p = pixelIdx * channels;
        const limit = byteCount - 2;
        while (outPos < limit) {
            const p2 = p + channels;
            out[outPos] = ((pixels[p] & 0x0f) << 4) | (pixels[p + 1] & 0x0f);
            out[outPos + 1] = ((pixels[p + 2] & 0x0f) << 4) | (pixels[p2] & 0x0f);
            out[outPos + 2] = ((pixels[p2 + 1] & 0x0f) << 4) | (pixels[p2 + 2] & 0x0f);
            outPos += 3;
            pixelIdx += 2;
            p = p2 + channels;
        }
    } else if (bpc === 2) {
        let p = pixelIdx * channels;
        const step2 = channels * 2;
        const step3 = channels * 3;
        const step4 = channels * 4;
        const limit = byteCount - 2;
        while (outPos < limit) {
            const p1 = p + channels;
            const p2 = p + step2;
            const p3 = p + step3;
            out[outPos] =
                ((pixels[p] & 3) << 6) |
                ((pixels[p + 1] & 3) << 4) |
                ((pixels[p + 2] & 3) << 2) |
                (pixels[p1] & 3);
            out[outPos + 1] =
                ((pixels[p1 + 1] & 3) << 6) |
                ((pixels[p1 + 2] & 3) << 4) |
                ((pixels[p2] & 3) << 2) |
                (pixels[p2 + 1] & 3);
            out[outPos + 2] =
                ((pixels[p2 + 2] & 3) << 6) |
                ((pixels[p3] & 3) << 4) |
                ((pixels[p3 + 1] & 3) << 2) |
                (pixels[p3 + 2] & 3);
            outPos += 3;
            pixelIdx += 4;
            p += step4;
        }
    } else if (bpc === 1) {
        let p = pixelIdx * channels;
        const step2 = channels * 2;
        const step3 = channels * 3;
        const step4 = channels * 4;
        const step5 = channels * 5;
        const step6 = channels * 6;
        const step7 = channels * 7;
        const step8 = channels * 8;
        const limit = byteCount - 2;
        while (outPos < limit) {
            const p1 = p + channels;
            const p2 = p + step2;
            const p3 = p + step3;
            const p4 = p + step4;
            const p5 = p + step5;
            const p6 = p + step6;
            const p7 = p + step7;
            out[outPos] =
                ((pixels[p] & 1) << 7) |
                ((pixels[p + 1] & 1) << 6) |
                ((pixels[p + 2] & 1) << 5) |
                ((pixels[p1] & 1) << 4) |
                ((pixels[p1 + 1] & 1) << 3) |
                ((pixels[p1 + 2] & 1) << 2) |
                ((pixels[p2] & 1) << 1) |
                (pixels[p2 + 1] & 1);
            out[outPos + 1] =
                ((pixels[p2 + 2] & 1) << 7) |
                ((pixels[p3] & 1) << 6) |
                ((pixels[p3 + 1] & 1) << 5) |
                ((pixels[p3 + 2] & 1) << 4) |
                ((pixels[p4] & 1) << 3) |
                ((pixels[p4 + 1] & 1) << 2) |
                ((pixels[p4 + 2] & 1) << 1) |
                (pixels[p5] & 1);
            out[outPos + 2] =
                ((pixels[p5 + 1] & 1) << 7) |
                ((pixels[p5 + 2] & 1) << 6) |
                ((pixels[p6] & 1) << 5) |
                ((pixels[p6 + 1] & 1) << 4) |
                ((pixels[p6 + 2] & 1) << 3) |
                ((pixels[p7] & 1) << 2) |
                ((pixels[p7 + 1] & 1) << 1) |
                (pixels[p7 + 2] & 1);
            outPos += 3;
            pixelIdx += 8;
            p += step8;
        }
    } else if (bpc === 3) {
        let p = pixelIdx * channels;
        const step2 = channels * 2;
        const step3 = channels * 3;
        const step4 = channels * 4;
        const step5 = channels * 5;
        const step6 = channels * 6;
        const step7 = channels * 7;
        const step8 = channels * 8;
        const limit = byteCount - 8;
        while (outPos < limit) {
            const p1 = p + channels;
            const p2 = p + step2;
            const p3 = p + step3;
            const p4 = p + step4;
            const p5 = p + step5;
            const p6 = p + step6;
            const p7 = p + step7;
            const w0 =
                ((pixels[p] & 7) << 21) |
                ((pixels[p + 1] & 7) << 18) |
                ((pixels[p + 2] & 7) << 15) |
                ((pixels[p1] & 7) << 12) |
                ((pixels[p1 + 1] & 7) << 9) |
                ((pixels[p1 + 2] & 7) << 6) |
                ((pixels[p2] & 7) << 3) |
                (pixels[p2 + 1] & 7);
            const w1 =
                ((pixels[p2 + 2] & 7) << 21) |
                ((pixels[p3] & 7) << 18) |
                ((pixels[p3 + 1] & 7) << 15) |
                ((pixels[p3 + 2] & 7) << 12) |
                ((pixels[p4] & 7) << 9) |
                ((pixels[p4 + 1] & 7) << 6) |
                ((pixels[p4 + 2] & 7) << 3) |
                (pixels[p5] & 7);
            const w2 =
                ((pixels[p5 + 1] & 7) << 21) |
                ((pixels[p5 + 2] & 7) << 18) |
                ((pixels[p6] & 7) << 15) |
                ((pixels[p6 + 1] & 7) << 12) |
                ((pixels[p6 + 2] & 7) << 9) |
                ((pixels[p7] & 7) << 6) |
                ((pixels[p7 + 1] & 7) << 3) |
                (pixels[p7 + 2] & 7);
            out[outPos] = (w0 >>> 16) & 0xff;
            out[outPos + 1] = (w0 >>> 8) & 0xff;
            out[outPos + 2] = w0 & 0xff;
            out[outPos + 3] = (w1 >>> 16) & 0xff;
            out[outPos + 4] = (w1 >>> 8) & 0xff;
            out[outPos + 5] = w1 & 0xff;
            out[outPos + 6] = (w2 >>> 16) & 0xff;
            out[outPos + 7] = (w2 >>> 8) & 0xff;
            out[outPos + 8] = w2 & 0xff;
            outPos += 9;
            pixelIdx += 8;
            p += step8;
        }
    }

    const lowMask = (1 << bpc) - 1;
    let ch = 0;
    let bitBuf = 0;
    let bitCount = 0;

    while (outPos < byteCount) {
        const val = pixels[pixelIdx * channels + ch] & lowMask;
        bitBuf = (bitBuf << bpc) | val;
        bitCount += bpc;

        if (bitCount >= 8) {
            bitCount -= 8;
            out[outPos++] = (bitBuf >>> bitCount) & 0xff;
            bitBuf &= (1 << bitCount) - 1;
        }

        ch++;
        if (ch === 3) {
            ch = 0;
            pixelIdx++;
        }
    }
    return out;
}

export function embedLsb(pixels, channels, width, height, envelopeBytes, bpc = 2) {
    if (channels !== 3 && channels !== 4) {
        throw new Error(`Unsupported carrier channel count: ${channels}`);
    }
    if (!Number.isInteger(bpc) || bpc < 1 || bpc > 4) {
        throw new Error(`Invalid LSB depth: ${bpc} (expected 1-4).`);
    }
    const capacity = maxStegoCapacity(width, height, bpc);
    if (envelopeBytes.length > capacity) {
        throw new Error(
            `Payload (${envelopeBytes.length} B) exceeds ${bpc}-bpc carrier capacity (${capacity} B).`
        );
    }

    const outPixels = pixels.slice();
    const preamble = new Uint8Array(PREAMBLE_BYTES);
    preamble.set(MAGIC_F2PS, 0);
    preamble[4] = (STEGO_VERSION << 4) | bpc;
    preamble[5] = crc8(preamble.subarray(0, 5));

    writeBitsRgb(outPixels, channels, 0, preamble, 1);
    writeBitsRgb(outPixels, channels, STEGO_PREAMBLE_PIXELS, envelopeBytes, bpc);
    return outPixels;
}

export function probeStegoHeader(headPixels, channels) {
    if ((channels !== 3 && channels !== 4) || !headPixels || headPixels.length < STEGO_PREAMBLE_PIXELS * channels) {
        return null;
    }

    const preamble = readBitsRgb(headPixels, channels, 0, PREAMBLE_BYTES, 1);
    for (let i = 0; i < 4; i++) {
        if (preamble[i] !== MAGIC_F2PS[i]) return null;
    }

    const version = preamble[4] >>> 4;
    const bpc = preamble[4] & 0x0f;
    if (version !== STEGO_VERSION || bpc < 1 || bpc > 4) return null;
    if (crc8(preamble.subarray(0, 5)) !== preamble[5]) return null;

    const headerPixels = Math.ceil((12 * 8) / (3 * bpc));
    if (headPixels.length < (STEGO_PREAMBLE_PIXELS + headerPixels) * channels) {
        return null;
    }

    const headerBytes = readBitsRgb(headPixels, channels, STEGO_PREAMBLE_PIXELS, 12, bpc);
    const info = inspectEnvelopeHeader(headerBytes);
    if (!info) return null;

    return {
        mode: 'stego',
        bpc,
        encrypted: info.encrypted,
    };
}

export function extractLsb(pixels, channels, width, height) {
    if (width * height <= STEGO_PREAMBLE_PIXELS) return null;

    const preamble = readBitsRgb(pixels, channels, 0, PREAMBLE_BYTES, 1);
    for (let i = 0; i < 4; i++) {
        if (preamble[i] !== MAGIC_F2PS[i]) return null;
    }

    const version = preamble[4] >>> 4;
    const bpc = preamble[4] & 0x0f;
    if (version !== STEGO_VERSION || bpc < 1 || bpc > 4) return null;
    if (crc8(preamble.subarray(0, 5)) !== preamble[5]) return null;

    const capacity = maxStegoCapacity(width, height, bpc);
    if (capacity < 12) {
        throw new Error('Stego carrier is too small to hold an F2PE header.');
    }

    const headerBytes = readBitsRgb(pixels, channels, STEGO_PREAMBLE_PIXELS, 12, bpc);
    const info = inspectEnvelopeHeader(headerBytes);
    if (!info) {
        throw new Error('Corrupted LSB stego payload (invalid F2PE header).');
    }
    if (info.totalLen > capacity) {
        throw new Error(`Corrupted LSB stego payload (declared ${info.totalLen} B exceeds capacity ${capacity} B).`);
    }

    const envelopeBytes = readBitsRgb(pixels, channels, STEGO_PREAMBLE_PIXELS, info.totalLen, bpc);
    return { envelopeBytes, bpc };
}
