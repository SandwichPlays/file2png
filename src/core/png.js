import { crc32Finalize, crc32Update } from './checksums.js';
import { shouldCompress, zlibCompressNative, zlibCompressStore, zlibDecompressNative, zlibDecompressStoreFast } from './deflate.js';

export const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('ascii');
const MAX_IDAT_CHUNK = 4 * 1024 * 1024;
const MAX_PRIVATE_CHUNK = 32 * 1024 * 1024;

export function isPngBytes(bytes) {
    if (!bytes || bytes.length < 8) return false;
    for (let i = 0; i < 8; i++) {
        if (bytes[i] !== PNG_SIGNATURE[i]) return false;
    }
    return true;
}

export function createPngChunk(type, data) {
    const typeBytes = TEXT_ENCODER.encode(type);
    if (typeBytes.length !== 4) {
        throw new Error(`Invalid PNG chunk type: ${type}`);
    }
    const payload = data instanceof Uint8Array ? data : new Uint8Array(data);
    const out = new Uint8Array(12 + payload.length);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);

    view.setUint32(0, payload.length, false);
    out.set(typeBytes, 4);
    out.set(payload, 8);

    let crc = crc32Update(typeBytes);
    crc = crc32Update(payload, crc);
    view.setUint32(8 + payload.length, crc32Finalize(crc), false);
    return out;
}

export function parsePngChunks(bytes) {
    if (!isPngBytes(bytes)) {
        throw new Error('Not a valid PNG file (invalid signature).');
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const chunks = [];
    let offset = 8;
    let sawIend = false;

    while (offset < bytes.length) {
        if (offset + 12 > bytes.length) {
            throw new Error('Truncated PNG chunk header.');
        }
        const length = view.getUint32(offset, false);
        if (length > 0x7fffffff || offset + 12 + length > bytes.length) {
            throw new Error('Corrupted PNG: chunk extends past end of file.');
        }

        const typeBytes = bytes.subarray(offset + 4, offset + 8);
        const type = TEXT_DECODER.decode(typeBytes);
        const data = bytes.subarray(offset + 8, offset + 8 + length);
        const expectedCrc = view.getUint32(offset + 8 + length, false);

        let crc = crc32Update(typeBytes);
        crc = crc32Update(data, crc);
        if (crc32Finalize(crc) !== expectedCrc) {
            throw new Error(`PNG corrupted: CRC-32 mismatch in ${type} chunk.`);
        }

        chunks.push({ type, data, offset, length });
        offset += 12 + length;

        if (type === 'IEND') {
            if (length !== 0) throw new Error('Invalid PNG: IEND chunk must be empty.');
            sawIend = true;
            break;
        }
    }

    if (chunks.length === 0 || chunks[0].type !== 'IHDR' || chunks[0].length !== 13) {
        throw new Error('Invalid PNG: missing or malformed IHDR chunk.');
    }
    if (!sawIend) {
        throw new Error('Invalid PNG: missing IEND chunk.');
    }
    return chunks;
}

export async function encodePng(pixels, width, height, { colorType = 6, compression = 'auto', onProgress } = {}) {
    const channels = colorType === 6 ? 4 : colorType === 2 ? 3 : 0;
    if (!channels) throw new Error(`Unsupported encode colorType: ${colorType}`);
    if (width <= 0 || height <= 0) throw new Error(`Invalid PNG dimensions: ${width}x${height}`);
    if (pixels.length !== width * height * channels) {
        throw new Error(`Pixel buffer length mismatch (expected ${width * height * channels}, got ${pixels.length}).`);
    }

    onProgress?.(5, 'Preparing scanlines...');
    const ihdr = new Uint8Array(13);
    const iv = new DataView(ihdr.buffer);
    iv.setUint32(0, width, false);
    iv.setUint32(4, height, false);
    ihdr[8] = 8;
    ihdr[9] = colorType;
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;

    const rowBytes = width * channels;
    const filtered = new Uint8Array((rowBytes + 1) * height);
    for (let y = 0; y < height; y++) {
        const srcOff = y * rowBytes;
        const dstOff = y * (rowBytes + 1);
        filtered[dstOff] = 0;
        filtered.set(pixels.subarray(srcOff, srcOff + rowBytes), dstOff + 1);
        if ((y & 255) === 0) {
            onProgress?.(5 + Math.round((y / height) * 25), 'Filtering scanlines...');
        }
    }

    onProgress?.(32, compression === 'fast' ? 'Writing Store blocks...' : 'Compressing PNG...');
    const usedZlib = await shouldCompress(pixels, compression);
    const compressed = usedZlib ? await zlibCompressNative(filtered) : zlibCompressStore(filtered);

    onProgress?.(85, 'Building IDAT chunks...');

    const ihdrChunk = createPngChunk('IHDR', ihdr);
    const iendChunk = createPngChunk('IEND', new Uint8Array(0));

    const idatChunks = [];
    for (let off = 0; off < compressed.length; off += MAX_IDAT_CHUNK) {
        const slice = compressed.subarray(off, Math.min(compressed.length, off + MAX_IDAT_CHUNK));
        idatChunks.push(createPngChunk('IDAT', slice));
    }

    let totalLen = PNG_SIGNATURE.length + ihdrChunk.length + iendChunk.length;
    for (let i = 0; i < idatChunks.length; i++) totalLen += idatChunks[i].length;

    const pngBytes = new Uint8Array(totalLen);
    let pos = 0;
    pngBytes.set(PNG_SIGNATURE, pos); pos += PNG_SIGNATURE.length;
    pngBytes.set(ihdrChunk, pos); pos += ihdrChunk.length;
    for (let i = 0; i < idatChunks.length; i++) {
        pngBytes.set(idatChunks[i], pos);
        pos += idatChunks[i].length;
    }
    pngBytes.set(iendChunk, pos);
    onProgress?.(100, 'PNG ready');

    return { pngBytes, usedZlib };
}

function paethPredictor(a, b, c) {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    if (pa <= pb && pa <= pc) return a;
    if (pb <= pc) return b;
    return c;
}

function unfilterScanline(filterType, raw, prev, curr, bpp) {
    const len = curr.length;
    switch (filterType) {
        case 0:
            curr.set(raw);
            break;
        case 1:
            for (let i = 0; i < len; i++) {
                curr[i] = (raw[i] + (i >= bpp ? curr[i - bpp] : 0)) & 0xff;
            }
            break;
        case 2:
            for (let i = 0; i < len; i++) {
                curr[i] = (raw[i] + prev[i]) & 0xff;
            }
            break;
        case 3:
            for (let i = 0; i < len; i++) {
                const left = i >= bpp ? curr[i - bpp] : 0;
                curr[i] = (raw[i] + ((left + prev[i]) >> 1)) & 0xff;
            }
            break;
        case 4:
            for (let i = 0; i < len; i++) {
                const left = i >= bpp ? curr[i - bpp] : 0;
                const up = prev[i];
                const upLeft = i >= bpp ? prev[i - bpp] : 0;
                curr[i] = (raw[i] + paethPredictor(left, up, upLeft)) & 0xff;
            }
            break;
        default:
            throw new Error(`Unsupported PNG scanline filter type: ${filterType}`);
    }
}

export async function decodePngPixels(bytes, { onProgress } = {}) {
    onProgress?.(5, 'Parsing PNG chunks...');
    const chunks = parsePngChunks(bytes);
    const ihdr = chunks[0].data;
    const iv = new DataView(ihdr.buffer, ihdr.byteOffset, ihdr.byteLength);

    const width = iv.getUint32(0, false);
    const height = iv.getUint32(4, false);
    const bitDepth = ihdr[8];
    const colorType = ihdr[9];
    const compression = ihdr[10];
    const filterMethod = ihdr[11];
    const interlace = ihdr[12];

    if (width === 0 || height === 0) {
        throw new Error(`Invalid PNG dimensions: ${width}x${height}.`);
    }
    if (bitDepth !== 8 || compression !== 0 || filterMethod !== 0 || interlace !== 0) {
        throw new Error(`Unsupported PNG encoding (depth=${bitDepth}, interlace=${interlace}). Expected 8-bit non-interlaced PNG.`);
    }

    const srcChannelsMap = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
    const srcChannels = srcChannelsMap[colorType];
    if (!srcChannels) {
        throw new Error(`Unsupported PNG color type: ${colorType}`);
    }

    let plte = null;
    let trns = null;
    const idatList = [];
    let idatTotal = 0;

    for (let i = 1; i < chunks.length; i++) {
        const c = chunks[i];
        if (c.type === 'IDAT') {
            idatList.push(c.data);
            idatTotal += c.length;
        } else if (c.type === 'PLTE') {
            plte = c.data;
        } else if (c.type === 'tRNS') {
            trns = c.data;
        }
    }

    if (idatTotal === 0) {
        throw new Error('Invalid PNG: missing IDAT chunk.');
    }
    if (colorType === 3 && !plte) {
        throw new Error('Invalid indexed PNG: missing PLTE chunk.');
    }

    const idatCombined = new Uint8Array(idatTotal);
    let idatPos = 0;
    for (let i = 0; i < idatList.length; i++) {
        idatCombined.set(idatList[i], idatPos);
        idatPos += idatList[i].length;
    }

    onProgress?.(25, 'Decompressing IDAT...');
    const srcRowBytes = width * srcChannels;
    const expectedLen = (srcRowBytes + 1) * height;
    const inflated = zlibDecompressStoreFast(idatCombined) ?? await zlibDecompressNative(idatCombined);
    if (inflated.length !== expectedLen) {
        throw new Error(`Corrupted PNG: expected ${expectedLen} inflated bytes, got ${inflated.length}.`);
    }

    const outChannels = (colorType === 6 || colorType === 4 || (colorType === 3 && trns !== null)) ? 4 : 3;
    const pixels = new Uint8Array(width * height * outChannels);
    const directRowOut = colorType === 6 || colorType === 2;
    const zeroRow = directRowOut ? new Uint8Array(srcRowBytes) : null;
    let prevRow = new Uint8Array(srcRowBytes);
    let currRow = new Uint8Array(srcRowBytes);

    for (let y = 0; y < height; y++) {
        const scanOff = y * (srcRowBytes + 1);
        const filterType = inflated[scanOff];
        const rawRow = inflated.subarray(scanOff + 1, scanOff + 1 + srcRowBytes);
        const outOff = y * width * outChannels;

        if (directRowOut) {
            if (filterType === 0) {
                pixels.set(rawRow, outOff);
            } else {
                const prev = y > 0 ? pixels.subarray(outOff - srcRowBytes, outOff) : zeroRow;
                unfilterScanline(filterType, rawRow, prev, pixels.subarray(outOff, outOff + srcRowBytes), srcChannels);
            }
            if ((y & 255) === 0) {
                onProgress?.(55 + Math.round((y / height) * 43), 'Unfiltering scanlines...');
            }
            continue;
        }

        unfilterScanline(filterType, rawRow, prevRow, currRow, srcChannels);

        if (colorType === 0) {
            for (let x = 0; x < width; x++) {
                const g = currRow[x];
                const dst = outOff + x * 3;
                pixels[dst] = g;
                pixels[dst + 1] = g;
                pixels[dst + 2] = g;
            }
        } else if (colorType === 4) {
            for (let x = 0; x < width; x++) {
                const g = currRow[x * 2];
                const a = currRow[x * 2 + 1];
                const dst = outOff + x * 4;
                pixels[dst] = g;
                pixels[dst + 1] = g;
                pixels[dst + 2] = g;
                pixels[dst + 3] = a;
            }
        } else if (colorType === 3) {
            for (let x = 0; x < width; x++) {
                const idx = currRow[x];
                const pOff = idx * 3;
                const dst = outOff + x * outChannels;
                pixels[dst] = plte[pOff] ?? 0;
                pixels[dst + 1] = plte[pOff + 1] ?? 0;
                pixels[dst + 2] = plte[pOff + 2] ?? 0;
                if (outChannels === 4) {
                    pixels[dst + 3] = idx < trns.length ? trns[idx] : 255;
                }
            }
        }

        const tmp = prevRow;
        prevRow = currRow;
        currRow = tmp;
        if ((y & 255) === 0) {
            onProgress?.(55 + Math.round((y / height) * 43), 'Unfiltering scanlines...');
        }
    }

    onProgress?.(100, 'PNG decoded');
    return { width, height, channels: outChannels, pixels };
}

export function splicePrivateChunks(carrierPngBytes, chunkType, payloadBytes) {
    const chunks = parsePngChunks(carrierPngBytes);
    const preserved = [];
    let totalLen = PNG_SIGNATURE.length;

    for (let i = 0; i < chunks.length; i++) {
        const c = chunks[i];
        if (c.type === chunkType || c.type === 'IEND') continue;
        const rawChunk = carrierPngBytes.subarray(c.offset, c.offset + 12 + c.length);
        preserved.push(rawChunk);
        totalLen += rawChunk.length;
    }

    const injected = [];
    if (payloadBytes.length === 0) {
        const ch = createPngChunk(chunkType, new Uint8Array(0));
        injected.push(ch);
        totalLen += ch.length;
    } else {
        for (let off = 0; off < payloadBytes.length; off += MAX_PRIVATE_CHUNK) {
            const slice = payloadBytes.subarray(off, Math.min(payloadBytes.length, off + MAX_PRIVATE_CHUNK));
            const ch = createPngChunk(chunkType, slice);
            injected.push(ch);
            totalLen += ch.length;
        }
    }

    const iendChunk = createPngChunk('IEND', new Uint8Array(0));
    totalLen += iendChunk.length;

    const out = new Uint8Array(totalLen);
    let pos = 0;
    out.set(PNG_SIGNATURE, pos); pos += PNG_SIGNATURE.length;
    for (let i = 0; i < preserved.length; i++) {
        out.set(preserved[i], pos);
        pos += preserved[i].length;
    }
    for (let i = 0; i < injected.length; i++) {
        out.set(injected[i], pos);
        pos += injected[i].length;
    }
    out.set(iendChunk, pos);
    return out;
}

export function extractPrivateChunks(pngBytes, chunkType) {
    const chunks = parsePngChunks(pngBytes);
    const matched = [];
    let total = 0;

    for (let i = 0; i < chunks.length; i++) {
        if (chunks[i].type === chunkType) {
            matched.push(chunks[i].data);
            total += chunks[i].length;
        }
    }

    if (matched.length === 0) return null;
    const out = new Uint8Array(total);
    let pos = 0;
    for (let i = 0; i < matched.length; i++) {
        out.set(matched[i], pos);
        pos += matched[i].length;
    }
    return out;
}
