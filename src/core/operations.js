import { inspectEnvelopeHeader, packEnvelope, sanitizeFileName, unpackEnvelope } from './envelope.js';
import {
    decodePngPixels,
    encodePng,
    extractPrivateChunks,
    isPngBytes,
    splicePrivateChunks,
} from './png.js';
import { chooseBestBpc, embedLsb, extractLsb } from './stego.js';

export const CHUNK_TYPE = 'fpDa';

function subProgress(onProgress, start, end) {
    if (!onProgress) return undefined;
    return (pct, label) => {
        const mapped = Math.round(start + (pct / 100) * (end - start));
        onProgress(mapped, label);
    };
}

function deriveHiddenFileName(carrierName) {
    const safe = sanitizeFileName(carrierName || 'carrier.png');
    const dot = safe.lastIndexOf('.');
    const stem = dot > 0 ? safe.slice(0, dot) : safe;
    if (safe.toLowerCase().endsWith('.png')) {
        return `${stem}.hidden.png`;
    }
    return `${stem}.png`;
}

export async function convertFileToPng(
    fileBytes,
    fileName,
    { compression = 'auto', password = '', onProgress } = {}
) {
    onProgress?.(5, password ? 'Hashing & encrypting...' : 'Hashing & packing...');
    const { envelopeBytes, sha256, encrypted } = await packEnvelope({
        fileName,
        rawBytes: fileBytes,
        compressMode: compression,
        password,
        allowInnerCompression: false, // PNG IDAT handles compression in a single pass
    });

    const totalPixels = Math.max(1, Math.ceil(envelopeBytes.length / 4));
    const width = Math.ceil(Math.sqrt(totalPixels));
    const height = Math.ceil(totalPixels / width);

    onProgress?.(25, `Encoding ${width}×${height} PNG...`);
    const rgba = new Uint8Array(width * height * 4);
    rgba.set(envelopeBytes);

    const { pngBytes, usedZlib } = await encodePng(rgba, width, height, {
        colorType: 6,
        compression,
        onProgress: subProgress(onProgress, 25, 99),
    });

    onProgress?.(100, 'Done');
    return {
        pngBytes,
        fileName: `${sanitizeFileName(fileName)}.png`,
        width,
        height,
        inputSize: fileBytes.length,
        outputSize: pngBytes.length,
        sha256,
        encrypted,
        usedZlib,
    };
}

export async function hideFileInPng({
    carrierBytes,
    carrierName = 'carrier.png',
    carrierDecoded = null,
    secretBytes,
    secretName,
    method = 'auto',
    bpc = 2,
    compression = 'auto',
    password = '',
    onProgress,
}) {
    onProgress?.(5, password ? 'Hashing & encrypting secret...' : 'Hashing & packing secret...');
    const { envelopeBytes, sha256, encrypted, compressed: usedZlib } = await packEnvelope({
        fileName: secretName,
        rawBytes: secretBytes,
        compressMode: compression,
        password,
        allowInnerCompression: true,
    });

    const carrierIsPng = carrierBytes ? isPngBytes(carrierBytes) : false;

    // Fast path: explicit chunk mode on a PNG carrier -> zero pixel decoding or re-encoding
    if (method === 'chunk' && carrierIsPng) {
        onProgress?.(55, 'Splicing private PNG chunk...');
        const pngBytes = splicePrivateChunks(carrierBytes, CHUNK_TYPE, envelopeBytes);
        onProgress?.(100, 'Done');
        return {
            pngBytes,
            fileName: deriveHiddenFileName(carrierName),
            width: carrierDecoded?.width ?? null,
            height: carrierDecoded?.height ?? null,
            inputSize: secretBytes.length,
            outputSize: pngBytes.length,
            sha256,
            encrypted,
            method: 'chunk',
            bpc: null,
            usedZlib,
        };
    }

    onProgress?.(25, 'Decoding carrier image...');
    const carrier = carrierDecoded || (carrierIsPng
        ? await decodePngPixels(carrierBytes, { onProgress: subProgress(onProgress, 25, 55) })
        : null);
    if (!carrier) {
        throw new Error('Non-PNG carrier must be decoded before hiding.');
    }

    const { width, height, channels, pixels } = carrier;

    let resolvedMethod = method;
    let resolvedBpc = bpc;
    if (method === 'auto') {
        const bestBpc = chooseBestBpc(width, height, envelopeBytes.length);
        if (bestBpc !== null) {
            resolvedMethod = 'stego';
            resolvedBpc = bestBpc;
        } else {
            resolvedMethod = 'chunk';
        }
    }

    let pngBytes;
    if (resolvedMethod === 'stego') {
        onProgress?.(58, `Embedding LSB (${resolvedBpc} bpc)...`);
        const stegoPixels = embedLsb(pixels, channels, width, height, envelopeBytes, resolvedBpc);
        onProgress?.(65, 'Encoding lossless PNG...');
        const encoded = await encodePng(stegoPixels, width, height, {
            colorType: channels === 4 ? 6 : 2,
            compression,
            onProgress: subProgress(onProgress, 65, 99),
        });
        pngBytes = encoded.pngBytes;
    } else if (resolvedMethod === 'chunk') {
        onProgress?.(60, 'Embedding private chunk...');
        if (carrierIsPng) {
            pngBytes = splicePrivateChunks(carrierBytes, CHUNK_TYPE, envelopeBytes);
        } else {
            const basePng = await encodePng(pixels, width, height, {
                colorType: channels === 4 ? 6 : 2,
                compression,
                onProgress: subProgress(onProgress, 60, 92),
            });
            onProgress?.(94, 'Splicing private PNG chunk...');
            pngBytes = splicePrivateChunks(basePng.pngBytes, CHUNK_TYPE, envelopeBytes);
        }
    } else {
        throw new Error(`Unknown hide method: ${method}`);
    }

    onProgress?.(100, 'Done');
    return {
        pngBytes,
        fileName: deriveHiddenFileName(carrierName),
        width,
        height,
        inputSize: secretBytes.length,
        outputSize: pngBytes.length,
        sha256,
        encrypted,
        method: resolvedMethod,
        bpc: resolvedMethod === 'stego' ? resolvedBpc : null,
        usedZlib,
    };
}

export async function extractFromPng(pngBytes, { password = '', onProgress } = {}) {
    onProgress?.(5, 'Scanning PNG chunks...');
    const chunkPayload = extractPrivateChunks(pngBytes, CHUNK_TYPE);
    if (chunkPayload && inspectEnvelopeHeader(chunkPayload)) {
        onProgress?.(55, 'Verifying & unpacking...');
        const unpacked = await unpackEnvelope(chunkPayload, { password });
        onProgress?.(100, 'Done');
        return {
            ...unpacked,
            mode: 'chunk',
            bpc: null,
            width: null,
            height: null,
            inputSize: pngBytes.length,
            outputSize: unpacked.bytes.length,
        };
    }

    onProgress?.(15, 'Decoding PNG pixels...');
    const { width, height, channels, pixels } = await decodePngPixels(pngBytes, {
        onProgress: subProgress(onProgress, 15, 70),
    });

    const convertInfo = inspectEnvelopeHeader(pixels);
    if (convertInfo && convertInfo.totalLen <= pixels.length) {
        onProgress?.(78, 'Verifying & unpacking...');
        const unpacked = await unpackEnvelope(pixels.subarray(0, convertInfo.totalLen), { password });
        onProgress?.(100, 'Done');
        return {
            ...unpacked,
            mode: 'convert',
            bpc: null,
            width,
            height,
            inputSize: pngBytes.length,
            outputSize: unpacked.bytes.length,
        };
    }

    onProgress?.(74, 'Scanning LSB pixels...');
    const stego = extractLsb(pixels, channels, width, height);
    if (stego) {
        onProgress?.(85, `Verifying LSB (${stego.bpc} bpc)...`);
        const unpacked = await unpackEnvelope(stego.envelopeBytes, { password });
        onProgress?.(100, 'Done');
        return {
            ...unpacked,
            mode: 'stego',
            bpc: stego.bpc,
            width,
            height,
            inputSize: pngBytes.length,
            outputSize: unpacked.bytes.length,
        };
    }

    throw new Error('No File2PNG data found in this PNG.');
}
