import { adler32Update, bytesEqual, crc32Finalize, crc32Update, hexFromBytes, Sha256 } from './checksums.js';
import { ChunkedSha256, decryptChunk, deriveAesKey, PasswordError } from './crypto.js';
import { zlibCompressNative } from './deflate.js';
import {
    createV2EnvelopeStream,
    ENVELOPE_VERSION,
    ENVELOPE_VERSION_V2,
    HEADER_LEN,
    inspectEnvelopeHeader,
    readUint48BE,
    sanitizeFileName,
    SHA256_LEN,
    unpackEnvelope,
} from './envelope.js';
import { createPngChunk, PNG_SIGNATURE } from './png.js';
import { extractLsb, probeStegoHeader, STEGO_PREAMBLE_PIXELS } from './stego.js';

const SLICE_CHUNK = 4 * 1024 * 1024;
const SAMPLE_SIZE = 32 * 1024;
const AUTO_COMPRESS_THRESHOLD = 0.92;
const MAX_STORE_BLOCK = 65535;
const CHUNK_TYPE = 'fpDa';
const TEXT_DECODER_ASCII = new TextDecoder('ascii');
const TEXT_DECODER_UTF8 = new TextDecoder('utf-8', { fatal: false });

export class StreamByteReader {
    constructor(readableStream) {
        this._reader = readableStream.getReader();
        this._buf = new Uint8Array(0);
        this._pos = 0;
        this._eof = false;
    }

    unread(bytes) {
        if (!bytes || bytes.length === 0) return;
        const rem = this._buf.length - this._pos;
        const merged = new Uint8Array(bytes.length + rem);
        merged.set(bytes, 0);
        if (rem > 0) merged.set(this._buf.subarray(this._pos), bytes.length);
        this._buf = merged;
        this._pos = 0;
    }

    async _fill() {
        if (this._eof) return false;
        while (true) {
            const { value, done } = await this._reader.read();
            if (done) {
                this._eof = true;
                return false;
            }
            if (value && value.length > 0) {
                this._buf = value;
                this._pos = 0;
                return true;
            }
        }
    }

    async readExact(n) {
        if (n === 0) return new Uint8Array(0);
        const out = new Uint8Array(n);
        let filled = 0;
        while (filled < n) {
            if (this._pos >= this._buf.length) {
                if (!(await this._fill())) {
                    throw new Error(`Unexpected end of stream (expected ${n} B, got ${filled} B).`);
                }
            }
            const avail = this._buf.length - this._pos;
            const take = Math.min(avail, n - filled);
            out.set(this._buf.subarray(this._pos, this._pos + take), filled);
            this._pos += take;
            filled += take;
        }
        return out;
    }

    async skipExact(n) {
        let remaining = n;
        while (remaining > 0) {
            if (this._pos >= this._buf.length) {
                if (!(await this._fill())) {
                    throw new Error(`Unexpected end of stream (${remaining} B short).`);
                }
            }
            const avail = this._buf.length - this._pos;
            const take = Math.min(avail, remaining);
            this._pos += take;
            remaining -= take;
        }
    }

    async pipeExact(n, onChunk, subChunkMax = SLICE_CHUNK) {
        let remaining = n;
        while (remaining > 0) {
            if (this._pos >= this._buf.length) {
                if (!(await this._fill())) {
                    throw new Error(`Unexpected end of stream (${remaining} B short).`);
                }
            }
            const avail = this._buf.length - this._pos;
            const take = Math.min(avail, remaining, subChunkMax);
            await onChunk(this._buf.subarray(this._pos, this._pos + take));
            this._pos += take;
            remaining -= take;
        }
    }

    async drain() {
        while (await this._fill()) {
            this._pos = this._buf.length;
        }
    }

    async cancel(reason) {
        await this._reader.cancel(reason).catch(() => {});
    }
}

export async function sampleShouldCompress(blob, mode = 'auto') {
    if (mode === 'fast') return false;
    if (mode === 'compact') return true;
    const size = blob.size ?? 0;
    if (size < 128) return false;
    const sample = new Uint8Array(await blob.slice(0, Math.min(SAMPLE_SIZE, size)).arrayBuffer());
    const compressed = await zlibCompressNative(sample);
    return compressed.length < sample.length * AUTO_COMPRESS_THRESHOLD;
}

function buildIhdr(width, height) {
    const ihdr = new Uint8Array(13);
    const iv = new DataView(ihdr.buffer);
    iv.setUint32(0, width, false);
    iv.setUint32(4, height, false);
    ihdr[8] = 8;
    ihdr[9] = 6; // RGBA
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    return createPngChunk('IHDR', ihdr);
}

function finalizeFramedChunk(chunkBuf, pos, t0, t1, t2, t3) {
    const payloadLen = pos - 8;
    chunkBuf[0] = (payloadLen >>> 24) & 0xff;
    chunkBuf[1] = (payloadLen >>> 16) & 0xff;
    chunkBuf[2] = (payloadLen >>> 8) & 0xff;
    chunkBuf[3] = payloadLen & 0xff;
    chunkBuf[4] = t0;
    chunkBuf[5] = t1;
    chunkBuf[6] = t2;
    chunkBuf[7] = t3;
    const crc = crc32Finalize(crc32Update(chunkBuf.subarray(4, pos)));
    chunkBuf[pos] = (crc >>> 24) & 0xff;
    chunkBuf[pos + 1] = (crc >>> 16) & 0xff;
    chunkBuf[pos + 2] = (crc >>> 8) & 0xff;
    chunkBuf[pos + 3] = crc & 0xff;
}

/**
 * Stream-encode payloadStream into an 8-bit RGBA PNG written directly to sink.
 */
export async function encodePngFromStream({ width, height, payloadStream, useZlib, sink, onProgress }) {
    if (width <= 0 || height <= 0) {
        throw new Error(`Invalid PNG dimensions: ${width}x${height}`);
    }

    const rowBytes = width * 4;
    const scanlineBytes = rowBytes + 1;
    const totalScanBytes = scanlineBytes * height;
    let totalWritten = 0;

    const writeSink = async (bytes, owned = false) => {
        totalWritten += bytes.length;
        await sink.write(bytes, owned);
    };

    await writeSink(PNG_SIGNATURE, false);
    await writeSink(buildIhdr(width, height), true);

    let idatChunk = new Uint8Array(12 + SLICE_CHUNK);
    let idatPos = 8;
    const idatLimit = 8 + SLICE_CHUNK;

    const flushIdat = async () => {
        if (idatPos <= 8) return;
        finalizeFramedChunk(idatChunk, idatPos, 0x49, 0x44, 0x41, 0x54); // 'IDAT'
        if (idatPos === idatLimit) {
            const ready = idatChunk;
            idatChunk = new Uint8Array(12 + SLICE_CHUNK);
            idatPos = 8;
            await writeSink(ready, true);
        } else {
            const view = idatChunk.subarray(0, idatPos + 4);
            idatPos = 8;
            await writeSink(view, false);
        }
    };

    const appendIdatBytes = async (bytes) => {
        let off = 0;
        while (off < bytes.length) {
            const space = idatLimit - idatPos;
            const take = Math.min(space, bytes.length - off);
            idatChunk.set(bytes.subarray(off, off + take), idatPos);
            idatPos += take;
            off += take;
            if (idatPos === idatLimit) {
                await flushIdat();
            }
        }
    };

    const payloadReader = payloadStream.getReader();
    let currentChunk = null;
    let currentPos = 0;
    let payloadDone = false;

    const ensurePayload = async () => {
        while (!payloadDone && (!currentChunk || currentPos >= currentChunk.length)) {
            const { value, done } = await payloadReader.read();
            if (done) {
                payloadDone = true;
                currentChunk = null;
                currentPos = 0;
            } else if (value && value.length > 0) {
                currentChunk = value;
                currentPos = 0;
            }
        }
    };

    if (!useZlib) {
        // Streaming RFC 1950 + Stored DEFLATE (BTYPE=00) with sync inner row loop
        idatChunk[idatPos++] = 0x78;
        idatChunk[idatPos++] = 0x01;

        let remainingScan = totalScanBytes;
        let blockRemaining = 0;
        let adler = 1;
        let rowsDone = 0;
        let rowCol = 0;
        const reportStep = Math.max(1, Math.floor(height / 100));

        try {
            while (rowsDone < height) {
                await ensurePayload();

                while (rowsDone < height && (payloadDone || currentPos < currentChunk.length)) {
                    if (blockRemaining === 0) {
                        if (idatLimit - idatPos < 5) {
                            await flushIdat();
                        }
                        const blockLen = Math.min(MAX_STORE_BLOCK, remainingScan);
                        const isLast = remainingScan === blockLen;
                        const nlen = (~blockLen) & 0xffff;
                        idatChunk[idatPos++] = isLast ? 0x01 : 0x00;
                        idatChunk[idatPos++] = blockLen & 0xff;
                        idatChunk[idatPos++] = (blockLen >>> 8) & 0xff;
                        idatChunk[idatPos++] = nlen & 0xff;
                        idatChunk[idatPos++] = (nlen >>> 8) & 0xff;
                        blockRemaining = blockLen;
                    }

                    if (rowCol === 0) {
                        if (idatPos >= idatLimit) {
                            await flushIdat();
                        }
                        idatChunk[idatPos++] = 0; // PNG filter type 0
                        const s1 = adler & 0xffff;
                        let s2 = (adler >>> 16) + s1;
                        if (s2 >= 65521) s2 -= 65521;
                        adler = ((s2 << 16) | s1) >>> 0;
                        remainingScan--;
                        blockRemaining--;
                        rowCol = 1;
                        continue;
                    }

                    if (idatPos >= idatLimit) {
                        await flushIdat();
                    }

                    const rowRem = scanlineBytes - rowCol;
                    const idatSpace = idatLimit - idatPos;

                    if (!payloadDone) {
                        const take = Math.min(rowRem, currentChunk.length - currentPos, blockRemaining, idatSpace);
                        const src = currentChunk.subarray(currentPos, currentPos + take);
                        idatChunk.set(src, idatPos);
                        adler = adler32Update(src, adler);
                        currentPos += take;
                        idatPos += take;
                        rowCol += take;
                        remainingScan -= take;
                        blockRemaining -= take;
                    } else {
                        const take = Math.min(rowRem, blockRemaining, idatSpace);
                        idatChunk.fill(0, idatPos, idatPos + take);
                        adler = adler32Update(idatChunk.subarray(idatPos, idatPos + take), adler);
                        idatPos += take;
                        rowCol += take;
                        remainingScan -= take;
                        blockRemaining -= take;
                    }

                    if (rowCol === scanlineBytes) {
                        rowCol = 0;
                        rowsDone++;
                        if (rowsDone % reportStep === 0) {
                            onProgress?.(10 + Math.round((rowsDone / height) * 86), 'Writing Store PNG...');
                        }
                    }
                }
            }

            if (!payloadDone) {
                if (currentChunk && currentPos < currentChunk.length) {
                    throw new Error('Payload exceeded PNG pixel capacity.');
                }
                const extra = await payloadReader.read();
                if (!extra.done && extra.value?.length > 0) {
                    throw new Error('Payload exceeded PNG pixel capacity.');
                }
            }

            if (idatLimit - idatPos < 4) {
                await flushIdat();
            }
            idatChunk[idatPos++] = (adler >>> 24) & 0xff;
            idatChunk[idatPos++] = (adler >>> 16) & 0xff;
            idatChunk[idatPos++] = (adler >>> 8) & 0xff;
            idatChunk[idatPos++] = adler & 0xff;
            await flushIdat();
        } catch (err) {
            await payloadReader.cancel(err).catch(() => {});
            throw err;
        }
    } else {
        // Streaming native CompressionStream('deflate') with batched sync row fill
        const compressor = new CompressionStream('deflate');
        const writer = compressor.writable.getWriter();
        const reader = compressor.readable.getReader();

        const producer = (async () => {
            const batchTarget = Math.max(scanlineBytes, 256 * 1024);
            let batch = new Uint8Array(batchTarget);
            let batchPos = 0;
            let rowsDone = 0;
            let rowCol = 0;
            const reportStep = Math.max(1, Math.floor(height / 100));

            try {
                while (rowsDone < height) {
                    await ensurePayload();

                    while (rowsDone < height && (payloadDone || currentPos < currentChunk.length)) {
                        if (rowCol === 0) {
                            if (batchPos + scanlineBytes > batch.length) {
                                await writer.write(batch.subarray(0, batchPos));
                                batch = new Uint8Array(batchTarget);
                                batchPos = 0;
                            }
                            batch[batchPos++] = 0;
                            rowCol = 1;
                            continue;
                        }

                        const rowRem = scanlineBytes - rowCol;
                        if (!payloadDone) {
                            const take = Math.min(rowRem, currentChunk.length - currentPos);
                            batch.set(currentChunk.subarray(currentPos, currentPos + take), batchPos);
                            currentPos += take;
                            batchPos += take;
                            rowCol += take;
                        } else {
                            batch.fill(0, batchPos, batchPos + rowRem);
                            batchPos += rowRem;
                            rowCol += rowRem;
                        }

                        if (rowCol === scanlineBytes) {
                            rowCol = 0;
                            rowsDone++;
                            if (rowsDone % reportStep === 0) {
                                onProgress?.(10 + Math.round((rowsDone / height) * 84), 'Compressing PNG...');
                            }
                        }
                    }
                }
                if (batchPos > 0) {
                    await writer.write(batch.subarray(0, batchPos));
                }
                if (!payloadDone) {
                    if (currentChunk && currentPos < currentChunk.length) {
                        throw new Error('Payload exceeded PNG pixel capacity.');
                    }
                    const extra = await payloadReader.read();
                    if (!extra.done && extra.value?.length > 0) {
                        throw new Error('Payload exceeded PNG pixel capacity.');
                    }
                }
                await writer.close();
            } catch (err) {
                await payloadReader.cancel(err).catch(() => {});
                await writer.abort(err).catch(() => {});
                throw err;
            }
        })();

        const consumer = (async () => {
            while (true) {
                const { value, done } = await reader.read();
                if (done) break;
                if (value && value.length > 0) {
                    await appendIdatBytes(value);
                }
            }
            await flushIdat();
        })();

        await Promise.all([producer, consumer]);
    }

    await writeSink(createPngChunk('IEND', new Uint8Array(0)), true);
    return { outputSize: totalWritten };
}

/**
 * Convert any File/Blob (including >2 GB) into a PNG written directly to sink.
 */
export async function convertFileStream({ file, compression = 'auto', password = '', sink, onProgress }) {
    const encrypted = typeof password === 'string' && password.length > 0;
    onProgress?.(3, encrypted ? 'Preparing encryption...' : 'Checking compressibility...');

    // Ciphertext is incompressible; skip sampling when password is set
    const usedZlib = encrypted ? false : await sampleShouldCompress(file, compression);

    let sha256Hex = '';
    const { layout, stream } = createV2EnvelopeStream({
        file,
        fileName: file.name,
        password,
        onSha256: (hex) => { sha256Hex = hex; },
    });

    const totalPixels = Math.max(1, Math.ceil(layout.totalLen / 4));
    const width = Math.ceil(Math.sqrt(totalPixels));
    const height = Math.ceil(totalPixels / width);

    if (width > 0x7fffffff || height > 0x7fffffff) {
        throw new Error('File exceeds maximum PNG dimensions.');
    }

    onProgress?.(8, `Encoding ${width}×${height} PNG...`);
    try {
        const { outputSize } = await encodePngFromStream({
            width,
            height,
            payloadStream: stream,
            useZlib: usedZlib,
            sink,
            onProgress,
        });
        await sink.close();
        onProgress?.(100, 'Done');
        return {
            fileName: `${sanitizeFileName(file.name)}.png`,
            width,
            height,
            inputSize: file.size ?? 0,
            outputSize,
            sha256: sha256Hex,
            encrypted,
            usedZlib,
        };
    } catch (err) {
        await sink.abort?.(err).catch(() => {});
        throw err;
    }
}

async function indexPngChunksFromBlob(blob) {
    const size = blob.size ?? 0;
    if (size < 8) {
        throw new Error('Not a valid PNG file (invalid signature).');
    }
    const sig = new Uint8Array(await blob.slice(0, 8).arrayBuffer());
    for (let i = 0; i < 8; i++) {
        if (sig[i] !== PNG_SIGNATURE[i]) {
            throw new Error('Not a valid PNG file (invalid signature).');
        }
    }

    const chunks = [];
    let offset = 8;
    let sawIend = false;

    while (offset < size) {
        if (offset + 12 > size) {
            throw new Error('Truncated PNG chunk header.');
        }
        const hdr = new Uint8Array(await blob.slice(offset, offset + 8).arrayBuffer());
        const hv = new DataView(hdr.buffer, hdr.byteOffset, hdr.byteLength);
        const length = hv.getUint32(0, false);
        if (length > 0x7fffffff || offset + 12 + length > size) {
            throw new Error('Corrupted PNG: chunk extends past end of file.');
        }
        const type = TEXT_DECODER_ASCII.decode(hdr.subarray(4, 8));
        chunks.push({ type, offset, length });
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

async function streamAndVerifyChunk(blob, chunk, onDataSlice = null, subSliceSize = SLICE_CHUNK) {
    const typeBuf = new Uint8Array(await blob.slice(chunk.offset + 4, chunk.offset + 8).arrayBuffer());
    let crc = crc32Update(typeBuf);

    let pos = chunk.offset + 8;
    const dataEnd = pos + chunk.length;
    while (pos < dataEnd) {
        const end = Math.min(dataEnd, pos + subSliceSize);
        const slice = new Uint8Array(await blob.slice(pos, end).arrayBuffer());
        crc = crc32Update(slice, crc);
        if (onDataSlice) {
            await onDataSlice(slice);
        }
        pos = end;
    }

    const crcBytes = new Uint8Array(await blob.slice(dataEnd, dataEnd + 4).arrayBuffer());
    const expectedCrc = new DataView(crcBytes.buffer, crcBytes.byteOffset, crcBytes.byteLength).getUint32(0, false);
    if (crc32Finalize(crc) !== expectedCrc) {
        throw new Error(`PNG corrupted: CRC-32 mismatch in ${chunk.type} chunk.`);
    }
}

function deriveHiddenFileName(carrierName) {
    const safe = sanitizeFileName(carrierName || 'carrier.png');
    const dot = safe.lastIndexOf('.');
    const stem = dot > 0 ? safe.slice(0, dot) : safe;
    return safe.toLowerCase().endsWith('.png') ? `${stem}.hidden.png` : `${stem}.png`;
}

/**
 * Stream-hide any secret File (including >2 GB) into a carrier PNG's fpDa chunks.
 */
export async function hideChunkStream({
    carrierFile,
    carrierName = 'carrier.png',
    secretFile,
    secretName,
    password = '',
    sink,
    onProgress,
}) {
    onProgress?.(4, 'Indexing carrier PNG...');
    const chunks = await indexPngChunksFromBlob(carrierFile);
    let outputSize = 0;

    const writeSink = async (bytes, owned = false) => {
        outputSize += bytes.length;
        await sink.write(bytes, owned);
    };

    try {
        await writeSink(PNG_SIGNATURE, false);

        // Read IHDR dims for reporting
        const ihdrBytes = new Uint8Array(await carrierFile.slice(chunks[0].offset + 8, chunks[0].offset + 21).arrayBuffer());
        const iv = new DataView(ihdrBytes.buffer, ihdrBytes.byteOffset, ihdrBytes.byteLength);
        const width = iv.getUint32(0, false);
        const height = iv.getUint32(4, false);

        for (let i = 0; i < chunks.length; i++) {
            const c = chunks[i];
            if (c.type === CHUNK_TYPE || c.type === 'IEND') continue;
            await streamAndVerifyChunk(carrierFile, c);
            let pos = c.offset;
            const end = c.offset + 12 + c.length;
            while (pos < end) {
                const sliceEnd = Math.min(end, pos + SLICE_CHUNK);
                await writeSink(new Uint8Array(await carrierFile.slice(pos, sliceEnd).arrayBuffer()), true);
                pos = sliceEnd;
            }
        }

        let sha256Hex = '';
        const secretSize = secretFile.size ?? 0;
        const { stream } = createV2EnvelopeStream({
            file: secretFile,
            fileName: secretName ?? secretFile.name,
            password,
            onReadProgress: (done, total) => {
                if (total > 0) {
                    onProgress?.(10 + Math.round((done / total) * 85), 'Streaming fpDa chunks...');
                }
            },
            onSha256: (hex) => { sha256Hex = hex; },
        });

        const reader = stream.getReader();
        let fpChunk = new Uint8Array(12 + SLICE_CHUNK);
        let fpPos = 8;
        const fpLimit = 8 + SLICE_CHUNK;

        const flushFpChunk = async () => {
            if (fpPos <= 8) return;
            finalizeFramedChunk(fpChunk, fpPos, 0x66, 0x70, 0x44, 0x61); // 'fpDa'
            if (fpPos === fpLimit) {
                const ready = fpChunk;
                fpChunk = new Uint8Array(12 + SLICE_CHUNK);
                fpPos = 8;
                await writeSink(ready, true);
            } else {
                const view = fpChunk.subarray(0, fpPos + 4);
                fpPos = 8;
                await writeSink(view, false);
            }
        };

        while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            let off = 0;
            while (off < value.length) {
                const take = Math.min(fpLimit - fpPos, value.length - off);
                fpChunk.set(value.subarray(off, off + take), fpPos);
                fpPos += take;
                off += take;
                if (fpPos === fpLimit) {
                    await flushFpChunk();
                }
            }
        }
        await flushFpChunk();

        await writeSink(createPngChunk('IEND', new Uint8Array(0)), true);
        await sink.close();
        onProgress?.(100, 'Done');

        return {
            fileName: deriveHiddenFileName(carrierName),
            width,
            height,
            inputSize: secretSize,
            outputSize,
            sha256: sha256Hex,
            encrypted: Boolean(password),
            method: 'chunk',
            bpc: null,
            usedZlib: false,
        };
    } catch (err) {
        await sink.abort?.(err).catch(() => {});
        throw err;
    }
}

async function unpackEnvelopeStream(byteReader, { password = '', mode, width, height, inputSize, sinkFactory, afterPayload, onProgress }) {
    const header = await byteReader.readExact(HEADER_LEN);
    const info = inspectEnvelopeHeader(header);
    if (!info) {
        throw new Error('Invalid File2PNG envelope header.');
    }

    // Legacy v1 in-memory envelope
    if (info.version === ENVELOPE_VERSION) {
        const body = await byteReader.readExact(info.bodyLen);
        await afterPayload?.();
        const full = new Uint8Array(HEADER_LEN + body.length);
        full.set(header, 0);
        full.set(body, HEADER_LEN);
        const unpacked = await unpackEnvelope(full, { password });

        const sink = await sinkFactory({
            fileName: unpacked.fileName,
            originalSize: unpacked.originalSize,
            encrypted: unpacked.encrypted,
            mode,
        });
        try {
            await sink.write(unpacked.bytes);
            await sink.close();
        } catch (err) {
            await sink.abort?.(err).catch(() => {});
            throw err;
        }

        return {
            fileName: unpacked.fileName,
            sha256: unpacked.sha256,
            encrypted: unpacked.encrypted,
            compressed: unpacked.compressed,
            originalSize: unpacked.originalSize,
            inputSize,
            outputSize: unpacked.originalSize,
            mode,
            bpc: null,
            width,
            height,
        };
    }

    if (info.version !== ENVELOPE_VERSION_V2) {
        throw new Error(`Unsupported F2PE version: ${info.version}.`);
    }

    let sink = null;
    try {
        const useChunked = info.chunkedSha256;
        const hasher = useChunked ? new ChunkedSha256() : new Sha256();
        let fileName;
        let origSize;
        let actualSha;

        if (!info.encrypted) {
            const nameLenBuf = await byteReader.readExact(2);
            const nameLen = new DataView(nameLenBuf.buffer).getUint16(0, false);
            if (nameLen === 0) throw new Error('Corrupted File2PNG filename metadata.');
            const nameBytes = await byteReader.readExact(nameLen);
            fileName = sanitizeFileName(TEXT_DECODER_UTF8.decode(nameBytes));

            const sizeBuf = await byteReader.readExact(6);
            origSize = readUint48BE(new DataView(sizeBuf.buffer), 0);

            sink = await sinkFactory({ fileName, originalSize: origSize, encrypted: false, mode });

            let written = 0;
            await byteReader.pipeExact(origSize, async (slice) => {
                if (useChunked) await hasher.update(slice, false);
                else hasher.update(slice);
                await sink.write(slice, false);
                written += slice.length;
                if (origSize > 0) {
                    onProgress?.(60 + Math.round((written / origSize) * 35), `Extracting ${fileName}...`);
                }
            });

            const expectedSha = await byteReader.readExact(SHA256_LEN);
            actualSha = useChunked ? await hasher.digest() : hasher.digest();
            if (!bytesEqual(actualSha, expectedSha)) {
                throw new Error('Integrity check failed: SHA-256 mismatch.');
            }
        } else {
            const prefix = await byteReader.readExact(36);
            const salt = prefix.subarray(0, 16);
            const baseNonce = prefix.subarray(16, 28);
            const pv = new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength);
            const chunkSize = pv.getUint32(28, false);
            const metaCipherLen = pv.getUint32(32, false);
            if (chunkSize === 0 || metaCipherLen < 24 || metaCipherLen > 70000) {
                throw new Error('Corrupted encrypted File2PNG header.');
            }
            const metaCipher = await byteReader.readExact(metaCipherLen);

            if (!password) {
                throw new PasswordError('Password required to decrypt this file.', 'PASSWORD_REQUIRED');
            }

            const key = await deriveAesKey(password, salt, 'decrypt');
            const metaPlain = await decryptChunk(key, baseNonce, 0, false, header, metaCipher);
            if (metaPlain.length < 8) {
                throw new Error('Corrupted encrypted File2PNG metadata.');
            }
            const mv = new DataView(metaPlain.buffer, metaPlain.byteOffset, metaPlain.byteLength);
            const nameLen = mv.getUint16(0, false);
            if (nameLen === 0 || metaPlain.length !== 2 + nameLen + 6) {
                throw new Error('Corrupted encrypted File2PNG filename metadata.');
            }
            fileName = sanitizeFileName(TEXT_DECODER_UTF8.decode(metaPlain.subarray(2, 2 + nameLen)));
            origSize = readUint48BE(mv, 2 + nameLen);

            sink = await sinkFactory({ fileName, originalSize: origSize, encrypted: true, mode });

            let remaining = origSize;
            let chunkIdx = 1;
            let written = 0;

            while (remaining > 0) {
                const plainLen = Math.min(chunkSize, remaining);
                const cipher = await byteReader.readExact(plainLen + 16);
                const plain = await decryptChunk(key, baseNonce, chunkIdx++, false, header, cipher);
                if (useChunked) await hasher.update(plain, false);
                else hasher.update(plain);
                await sink.write(plain, true);
                remaining -= plainLen;
                written += plainLen;
                if (origSize > 0) {
                    onProgress?.(60 + Math.round((written / origSize) * 35), `Decrypting ${fileName}...`);
                }
            }

            const trailerCipher = await byteReader.readExact(SHA256_LEN + 16);
            const expectedSha = await decryptChunk(key, baseNonce, chunkIdx, true, header, trailerCipher);
            actualSha = useChunked ? await hasher.digest() : hasher.digest();
            if (!bytesEqual(actualSha, expectedSha)) {
                throw new Error('Integrity check failed: SHA-256 mismatch.');
            }
        }

        await afterPayload?.();
        await sink.close();
        onProgress?.(100, 'Done');

        return {
            fileName,
            sha256: hexFromBytes(actualSha),
            encrypted: info.encrypted,
            compressed: false,
            originalSize: origSize,
            inputSize,
            outputSize: origSize,
            mode,
            bpc: null,
            width,
            height,
        };
    } catch (err) {
        if (sink) {
            await sink.abort?.(err).catch(() => {});
        }
        throw err;
    }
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

function unfilterRow(filterType, raw, prev, curr, bpp) {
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

/**
 * Stream-extract any File2PNG image (chunk, convert v1/v2, or LSB stego) including >2 GB PNGs.
 */
export async function extractFileStream({ file, password = '', sinkFactory, onProgress }) {
    onProgress?.(5, 'Scanning PNG chunks...');
    const chunks = await indexPngChunksFromBlob(file);
    const inputSize = file.size ?? 0;

    // Verify non-IDAT/non-fpDa chunks first? Actually verify IHDR immediately, and verify remaining chunks along chosen path.
    await streamAndVerifyChunk(file, chunks[0]); // IHDR
    const ihdrBytes = new Uint8Array(await file.slice(chunks[0].offset + 8, chunks[0].offset + 21).arrayBuffer());
    const iv = new DataView(ihdrBytes.buffer, ihdrBytes.byteOffset, ihdrBytes.byteLength);
    const width = iv.getUint32(0, false);
    const height = iv.getUint32(4, false);
    const bitDepth = ihdrBytes[8];
    const colorType = ihdrBytes[9];
    const compression = ihdrBytes[10];
    const filterMethod = ihdrBytes[11];
    const interlace = ihdrBytes[12];

    // Priority 1: fpDa private chunks (zero IDAT decompression)
    const fpDaChunks = chunks.filter((c) => c.type === CHUNK_TYPE);
    if (fpDaChunks.length > 0) {
        let pumpErr = null;
        let fpIdx = 0;
        let fpDataPos = 0;
        let fpDataEnd = 0;
        let fpCrc = 0;
        const fpSliceSize = SLICE_CHUNK;

        const fpDaStream = new ReadableStream({
            async pull(controller) {
                try {
                    while (fpIdx < fpDaChunks.length) {
                        const chunk = fpDaChunks[fpIdx];
                        if (fpDataEnd === 0 && fpDataPos === 0) {
                            const typeBuf = new Uint8Array(await file.slice(chunk.offset + 4, chunk.offset + 8).arrayBuffer());
                            fpCrc = crc32Update(typeBuf);
                            fpDataPos = chunk.offset + 8;
                            fpDataEnd = fpDataPos + chunk.length;
                            if (chunk.length === 0) {
                                const crcBytes = new Uint8Array(await file.slice(fpDataEnd, fpDataEnd + 4).arrayBuffer());
                                const expected = new DataView(crcBytes.buffer, crcBytes.byteOffset, crcBytes.byteLength).getUint32(0, false);
                                if (crc32Finalize(fpCrc) !== expected) {
                                    throw new Error(`PNG corrupted: CRC-32 mismatch in ${chunk.type} chunk.`);
                                }
                                fpIdx++;
                                fpDataPos = 0;
                                fpDataEnd = 0;
                                continue;
                            }
                        }

                        const end = Math.min(fpDataEnd, fpDataPos + fpSliceSize);
                        const slice = new Uint8Array(await file.slice(fpDataPos, end).arrayBuffer());
                        fpCrc = crc32Update(slice, fpCrc);
                        fpDataPos = end;

                        if (fpDataPos === fpDataEnd) {
                            const crcBytes = new Uint8Array(await file.slice(fpDataEnd, fpDataEnd + 4).arrayBuffer());
                            const expected = new DataView(crcBytes.buffer, crcBytes.byteOffset, crcBytes.byteLength).getUint32(0, false);
                            if (crc32Finalize(fpCrc) !== expected) {
                                throw new Error(`PNG corrupted: CRC-32 mismatch in ${chunk.type} chunk.`);
                            }
                            fpIdx++;
                            fpDataPos = 0;
                            fpDataEnd = 0;
                        }

                        controller.enqueue(slice);
                        return;
                    }

                    await streamAndVerifyChunk(file, chunks[chunks.length - 1]); // IEND
                    controller.close();
                } catch (err) {
                    pumpErr = err;
                    controller.error(err);
                }
            },
        });
        const reader = new StreamByteReader(fpDaStream);
        try {
            return await unpackEnvelopeStream(reader, {
                password,
                mode: 'chunk',
                width: null,
                height: null,
                inputSize,
                sinkFactory,
                afterPayload: async () => {
                    await reader.drain();
                    if (pumpErr) throw pumpErr;
                },
                onProgress,
            });
        } catch (err) {
            await reader.cancel(err);
            throw err;
        }
    }

    // Priority 2: IDAT pixel stream (Convert or LSB Stego)
    if (width === 0 || height === 0) {
        throw new Error(`Invalid PNG dimensions: ${width}x${height}.`);
    }
    if (bitDepth !== 8 || compression !== 0 || filterMethod !== 0 || interlace !== 0) {
        throw new Error(`Unsupported PNG encoding (depth=${bitDepth}, interlace=${interlace}).`);
    }
    const srcChannelsMap = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
    const srcChannels = srcChannelsMap[colorType];
    if (!srcChannels) throw new Error(`Unsupported PNG color type: ${colorType}`);

    let plte = null;
    let trns = null;
    const idatChunks = [];
    const otherChunks = [];
    let idatTotalLen = 0;

    for (let i = 1; i < chunks.length; i++) {
        const c = chunks[i];
        if (c.type === 'IDAT') {
            idatChunks.push(c);
            idatTotalLen += c.length;
        } else {
            otherChunks.push(c);
            if (c.type === 'PLTE') {
                await streamAndVerifyChunk(file, c);
                plte = new Uint8Array(await file.slice(c.offset + 8, c.offset + 8 + c.length).arrayBuffer());
            } else if (c.type === 'tRNS') {
                await streamAndVerifyChunk(file, c);
                trns = new Uint8Array(await file.slice(c.offset + 8, c.offset + 8 + c.length).arrayBuffer());
            }
        }
    }

    if (idatChunks.length === 0) throw new Error('Invalid PNG: missing IDAT chunk.');
    if (colorType === 3 && !plte) throw new Error('Invalid indexed PNG: missing PLTE chunk.');

    const outChannels = (colorType === 6 || colorType === 4 || (colorType === 3 && trns !== null)) ? 4 : 3;
    const srcRowBytes = width * srcChannels;
    const scanlineBytes = srcRowBytes + 1;
    const outRowBytes = width * outChannels;

    // Detect uncompressed Stored-DEFLATE stream so we can bypass DecompressionStream and extra copies
    const canTryStoredFastPath = (colorType === 6 || colorType === 2) && idatTotalLen >= scanlineBytes * height + 11;
    let useStoredFastPath = false;
    if (canTryStoredFastPath) {
        const head3 = new Uint8Array(3);
        let got = 0;
        for (let i = 0; i < idatChunks.length && got < 3; i++) {
            const c = idatChunks[i];
            if (c.length === 0) continue;
            const take = Math.min(3 - got, c.length);
            const s = new Uint8Array(await file.slice(c.offset + 8, c.offset + 8 + take).arrayBuffer());
            head3.set(s, got);
            got += take;
        }
        if (got === 3) {
            const cmf = head3[0];
            const flg = head3[1];
            const b0 = head3[2];
            useStoredFastPath =
                (cmf & 0x0f) === 8 &&
                (cmf >>> 4) <= 7 &&
                (((cmf << 8) | flg) % 31) === 0 &&
                (flg & 0x20) === 0 &&
                (b0 & 0x06) === 0;
        }
    }

    let pixelStream;

    if (useStoredFastPath) {
        let idatIdx = 0;
        let chunkDataPos = 0;
        let chunkDataEnd = 0;
        let chunkCrc = 0;

        const nextIdatSlice = async () => {
            while (idatIdx < idatChunks.length) {
                const chunk = idatChunks[idatIdx];
                if (chunkDataEnd === 0 && chunkDataPos === 0) {
                    const typeBuf = new Uint8Array(await file.slice(chunk.offset + 4, chunk.offset + 8).arrayBuffer());
                    chunkCrc = crc32Update(typeBuf);
                    chunkDataPos = chunk.offset + 8;
                    chunkDataEnd = chunkDataPos + chunk.length;
                    if (chunk.length === 0) {
                        const crcBytes = new Uint8Array(await file.slice(chunkDataEnd, chunkDataEnd + 4).arrayBuffer());
                        const expected = new DataView(crcBytes.buffer, crcBytes.byteOffset, crcBytes.byteLength).getUint32(0, false);
                        if (crc32Finalize(chunkCrc) !== expected) {
                            throw new Error(`PNG corrupted: CRC-32 mismatch in ${chunk.type} chunk.`);
                        }
                        idatIdx++;
                        chunkDataPos = 0;
                        chunkDataEnd = 0;
                        continue;
                    }
                }

                const end = Math.min(chunkDataEnd, chunkDataPos + SLICE_CHUNK);
                const slice = new Uint8Array(await file.slice(chunkDataPos, end).arrayBuffer());
                chunkCrc = crc32Update(slice, chunkCrc);
                chunkDataPos = end;

                if (chunkDataPos === chunkDataEnd) {
                    const crcBytes = new Uint8Array(await file.slice(chunkDataEnd, chunkDataEnd + 4).arrayBuffer());
                    const expected = new DataView(crcBytes.buffer, crcBytes.byteOffset, crcBytes.byteLength).getUint32(0, false);
                    if (crc32Finalize(chunkCrc) !== expected) {
                        throw new Error(`PNG corrupted: CRC-32 mismatch in ${chunk.type} chunk.`);
                    }
                    idatIdx++;
                    chunkDataPos = 0;
                    chunkDataEnd = 0;
                }
                return slice;
            }
            return null;
        };

        let rawBuf = null;
        let rawPos = 0;
        let zState = 'ZLIB_HDR';
        const hdrBuf = new Uint8Array(5);
        let hdrPos = 0;
        let isLastBlock = false;
        let blockRem = 0;
        let adler = 1;
        let pendingPart = null;
        let pendingPartPos = 0;

        const prevRow = new Uint8Array(srcRowBytes);
        const scanline = new Uint8Array(scanlineBytes);
        let scanPos = 0;
        let rowsRead = 0;
        const rowsPerBatch = Math.max(1, Math.floor(SLICE_CHUNK / outRowBytes));
        const outBatchSize = rowsPerBatch * outRowBytes;
        let outBatch = new Uint8Array(outBatchSize);
        let outPos = 0;
        let lastRowOutPos = -1;

        const syncPrevRow = () => {
            if (lastRowOutPos >= 0) {
                prevRow.set(outBatch.subarray(lastRowOutPos, lastRowOutPos + outRowBytes));
                lastRowOutPos = -1;
            }
        };

        const emitOutBatch = (controller) => {
            if (outPos === 0) return;
            syncPrevRow();
            const ready = outPos === outBatchSize ? outBatch : outBatch.subarray(0, outPos);
            outBatch = new Uint8Array(outBatchSize);
            outPos = 0;
            controller.enqueue(ready);
        };

        pixelStream = new ReadableStream({
            async pull(controller) {
                try {
                    while (true) {
                        while (pendingPart && pendingPartPos < pendingPart.length) {
                            const part = pendingPart;
                            let pPos = pendingPartPos;

                            while (pPos < part.length) {
                                if (rowsRead >= height) {
                                    throw new Error('Corrupted PNG: extra inflated pixel data past IHDR height.');
                                }

                                if (
                                    scanPos === 0 &&
                                    part[pPos] === 0 &&
                                    part.length - pPos >= scanlineBytes &&
                                    outBatchSize - outPos >= outRowBytes
                                ) {
                                    outBatch.set(part.subarray(pPos + 1, pPos + scanlineBytes), outPos);
                                    lastRowOutPos = outPos;
                                    outPos += outRowBytes;
                                    pPos += scanlineBytes;
                                    rowsRead++;
                                    if (outPos === outBatchSize) {
                                        pendingPartPos = pPos;
                                        emitOutBatch(controller);
                                        return;
                                    }
                                    continue;
                                }

                                const take = Math.min(scanlineBytes - scanPos, part.length - pPos);
                                scanline.set(part.subarray(pPos, pPos + take), scanPos);
                                scanPos += take;
                                pPos += take;

                                if (scanPos === scanlineBytes) {
                                    if (scanline[0] === 0) {
                                        outBatch.set(scanline.subarray(1), outPos);
                                    } else {
                                        syncPrevRow();
                                        unfilterRow(
                                            scanline[0],
                                            scanline.subarray(1),
                                            prevRow,
                                            outBatch.subarray(outPos, outPos + outRowBytes),
                                            srcChannels
                                        );
                                    }
                                    lastRowOutPos = outPos;
                                    outPos += outRowBytes;
                                    scanPos = 0;
                                    rowsRead++;
                                    if (outPos === outBatchSize) {
                                        pendingPartPos = pPos;
                                        emitOutBatch(controller);
                                        return;
                                    }
                                }
                            }

                            pendingPart = null;
                            pendingPartPos = 0;
                        }

                        if (zState === 'DONE') {
                            while (await nextIdatSlice() !== null) {
                                // Drain and CRC-verify any remaining empty/trailing IDAT chunks
                            }
                            for (let i = 0; i < otherChunks.length; i++) {
                                if (otherChunks[i].type !== 'PLTE' && otherChunks[i].type !== 'tRNS') {
                                    await streamAndVerifyChunk(file, otherChunks[i]);
                                }
                            }
                            if (scanPos !== 0 || rowsRead !== height) {
                                throw new Error(`Corrupted PNG: expected ${height} scanlines, decoded ${rowsRead}.`);
                            }
                            if (outPos > 0) {
                                emitOutBatch(controller);
                            }
                            controller.close();
                            return;
                        }

                        if (!rawBuf || rawPos >= rawBuf.length) {
                            rawBuf = await nextIdatSlice();
                            rawPos = 0;
                            if (!rawBuf) {
                                throw new Error('Corrupted zlib stream: unexpected end of IDAT data.');
                            }
                        }

                        if (zState === 'ZLIB_HDR') {
                            const need = 2 - hdrPos;
                            const take = Math.min(need, rawBuf.length - rawPos);
                            hdrBuf.set(rawBuf.subarray(rawPos, rawPos + take), hdrPos);
                            hdrPos += take;
                            rawPos += take;
                            if (hdrPos === 2) {
                                const cmf = hdrBuf[0];
                                const flg = hdrBuf[1];
                                if ((cmf & 0x0f) !== 8 || (cmf >>> 4) > 7 || (((cmf << 8) | flg) % 31) !== 0 || (flg & 0x20) !== 0) {
                                    throw new Error('Corrupted zlib header.');
                                }
                                hdrPos = 0;
                                zState = 'BLOCK_HDR';
                            }
                        } else if (zState === 'BLOCK_HDR') {
                            const need = 5 - hdrPos;
                            const take = Math.min(need, rawBuf.length - rawPos);
                            hdrBuf.set(rawBuf.subarray(rawPos, rawPos + take), hdrPos);
                            hdrPos += take;
                            rawPos += take;
                            if (hdrPos === 5) {
                                const b0 = hdrBuf[0];
                                if ((b0 & 0x06) !== 0) {
                                    throw new Error('Corrupted stored DEFLATE block.');
                                }
                                const blockLen = hdrBuf[1] | (hdrBuf[2] << 8);
                                const nlen = hdrBuf[3] | (hdrBuf[4] << 8);
                                if (((blockLen ^ nlen) & 0xffff) !== 0xffff) {
                                    throw new Error('Corrupted stored DEFLATE block length.');
                                }
                                isLastBlock = (b0 & 1) !== 0;
                                blockRem = blockLen;
                                hdrPos = 0;
                                if (blockRem === 0) {
                                    zState = isLastBlock ? 'ADLER_TRAILER' : 'BLOCK_HDR';
                                } else {
                                    zState = 'BLOCK_DATA';
                                }
                            }
                        } else if (zState === 'BLOCK_DATA') {
                            const take = Math.min(blockRem, rawBuf.length - rawPos);
                            const part = rawBuf.subarray(rawPos, rawPos + take);
                            rawPos += take;
                            adler = adler32Update(part, adler);
                            blockRem -= take;
                            if (blockRem === 0) {
                                zState = isLastBlock ? 'ADLER_TRAILER' : 'BLOCK_HDR';
                                hdrPos = 0;
                            }
                            pendingPart = part;
                            pendingPartPos = 0;
                        } else if (zState === 'ADLER_TRAILER') {
                            const need = 4 - hdrPos;
                            const take = Math.min(need, rawBuf.length - rawPos);
                            hdrBuf.set(rawBuf.subarray(rawPos, rawPos + take), hdrPos);
                            hdrPos += take;
                            rawPos += take;
                            if (hdrPos === 4) {
                                const expectedAdler = (
                                    (hdrBuf[0] << 24) |
                                    (hdrBuf[1] << 16) |
                                    (hdrBuf[2] << 8) |
                                    hdrBuf[3]
                                ) >>> 0;
                                if (adler !== expectedAdler) {
                                    throw new Error('Corrupted zlib stream: Adler-32 checksum mismatch.');
                                }
                                hdrPos = 0;
                                zState = 'DONE';
                            }
                        }
                    }
                } catch (err) {
                    controller.error(err);
                }
            },
        });
    } else {
        const decompressor = new DecompressionStream('deflate');
        const decompWriter = decompressor.writable.getWriter();
        const decompReader = decompressor.readable.getReader();

        let cancelled = false;
        let idatPumpError = null;
        const idatPumpPromise = (async () => {
            try {
                for (let i = 0; i < idatChunks.length; i++) {
                    if (cancelled) return;
                    await streamAndVerifyChunk(
                        file,
                        idatChunks[i],
                        async (slice) => {
                            if (cancelled) return;
                            await decompWriter.write(slice);
                        },
                        512 * 1024
                    );
                }
                if (cancelled) return;
                for (let i = 0; i < otherChunks.length; i++) {
                    if (otherChunks[i].type !== 'PLTE' && otherChunks[i].type !== 'tRNS') {
                        await streamAndVerifyChunk(file, otherChunks[i]);
                    }
                }
                await decompWriter.close();
            } catch (err) {
                if (!cancelled) {
                    idatPumpError = err;
                    await decompWriter.abort(err).catch(() => {});
                }
            }
        })();

        const directRowOut = colorType === 6 || colorType === 2;
        let prevRow = new Uint8Array(srcRowBytes);
        let currRow = new Uint8Array(srcRowBytes);
        const scanline = new Uint8Array(scanlineBytes);
        let scanPos = 0;
        let rowsRead = 0;
        const rowsPerBatch = Math.max(1, Math.floor((1024 * 1024) / outRowBytes));
        const batchSize = rowsPerBatch * outRowBytes;
        let outBatch = new Uint8Array(batchSize);
        let outPos = 0;
        let lastRowOutPos = -1;
        const expandedRow = directRowOut ? null : new Uint8Array(outRowBytes);

        const syncPrevDirect = () => {
            if (lastRowOutPos >= 0) {
                prevRow.set(outBatch.subarray(lastRowOutPos, lastRowOutPos + outRowBytes));
                lastRowOutPos = -1;
            }
        };

        const emitDecompBatch = (controller) => {
            if (outPos === 0) return;
            if (directRowOut) syncPrevDirect();
            const ready = outPos === batchSize ? outBatch : outBatch.subarray(0, outPos);
            outBatch = new Uint8Array(batchSize);
            outPos = 0;
            controller.enqueue(ready);
        };

        pixelStream = new ReadableStream({
            async pull(controller) {
                try {
                    while (true) {
                        const { value, done } = await decompReader.read();
                        if (done) {
                            await idatPumpPromise;
                            if (idatPumpError) throw idatPumpError;
                            if (scanPos !== 0 || rowsRead !== height) {
                                throw new Error(`Corrupted PNG: expected ${height} scanlines, decoded ${rowsRead}.`);
                            }
                            if (outPos > 0) {
                                emitDecompBatch(controller);
                            }
                            controller.close();
                            return;
                        }

                        let pos = 0;
                        while (pos < value.length) {
                            if (rowsRead >= height) {
                                throw new Error('Corrupted PNG: extra inflated pixel data past IHDR height.');
                            }
                            const take = Math.min(scanlineBytes - scanPos, value.length - pos);
                            scanline.set(value.subarray(pos, pos + take), scanPos);
                            scanPos += take;
                            pos += take;

                            if (scanPos === scanlineBytes) {
                                if (directRowOut) {
                                    if (scanline[0] === 0) {
                                        outBatch.set(scanline.subarray(1), outPos);
                                    } else {
                                        syncPrevDirect();
                                        unfilterRow(
                                            scanline[0],
                                            scanline.subarray(1),
                                            prevRow,
                                            outBatch.subarray(outPos, outPos + outRowBytes),
                                            srcChannels
                                        );
                                    }
                                    lastRowOutPos = outPos;
                                } else {
                                    unfilterRow(scanline[0], scanline.subarray(1), prevRow, currRow, srcChannels);
                                    if (colorType === 0) {
                                        for (let x = 0; x < width; x++) {
                                            const g = currRow[x];
                                            const d = x * 3;
                                            expandedRow[d] = g;
                                            expandedRow[d + 1] = g;
                                            expandedRow[d + 2] = g;
                                        }
                                    } else if (colorType === 4) {
                                        for (let x = 0; x < width; x++) {
                                            const g = currRow[x * 2];
                                            const a = currRow[x * 2 + 1];
                                            const d = x * 4;
                                            expandedRow[d] = g;
                                            expandedRow[d + 1] = g;
                                            expandedRow[d + 2] = g;
                                            expandedRow[d + 3] = a;
                                        }
                                    } else if (colorType === 3) {
                                        for (let x = 0; x < width; x++) {
                                            const idx = currRow[x];
                                            const pOff = idx * 3;
                                            const d = x * outChannels;
                                            expandedRow[d] = plte[pOff] ?? 0;
                                            expandedRow[d + 1] = plte[pOff + 1] ?? 0;
                                            expandedRow[d + 2] = plte[pOff + 2] ?? 0;
                                            if (outChannels === 4) {
                                                expandedRow[d + 3] = idx < trns.length ? trns[idx] : 255;
                                            }
                                        }
                                    }
                                    outBatch.set(expandedRow, outPos);
                                    const tmp = prevRow;
                                    prevRow = currRow;
                                    currRow = tmp;
                                }

                                outPos += outRowBytes;
                                scanPos = 0;
                                rowsRead++;

                                if (outPos === batchSize) {
                                    emitDecompBatch(controller);
                                }
                            }
                        }

                        if (outPos > 0) {
                            emitDecompBatch(controller);
                            return;
                        }
                    }
                } catch (err) {
                    cancelled = true;
                    await decompReader.cancel(err).catch(() => {});
                    await decompWriter.abort(err).catch(() => {});
                    await idatPumpPromise;
                    controller.error(idatPumpError || err);
                }
            },
            async cancel(reason) {
                cancelled = true;
                await decompReader.cancel(reason).catch(() => {});
                await decompWriter.abort(reason).catch(() => {});
                await idatPumpPromise;
            },
        });
    }

    const pixelReader = new StreamByteReader(pixelStream);
    try {
        onProgress?.(20, 'Decoding PNG pixels...');
        const totalPixelBytes = width * height * outChannels;
        const peekLen = Math.min(HEADER_LEN, totalPixelBytes);
        const peek = await pixelReader.readExact(peekLen);
        const convertInfo = inspectEnvelopeHeader(peek);

        if (convertInfo && convertInfo.totalLen <= totalPixelBytes) {
            pixelReader.unread(peek);
            return await unpackEnvelopeStream(pixelReader, {
                password,
                mode: 'convert',
                width,
                height,
                inputSize,
                sinkFactory,
                afterPayload: async () => {
                    const remainingPad = totalPixelBytes - convertInfo.totalLen;
                    if (remainingPad > 0) await pixelReader.skipExact(remainingPad);
                    await pixelReader.drain();
                },
                onProgress,
            });
        }

        // Check if LSB stego preamble exists in first 16 pixels before buffering full image
        pixelReader.unread(peek);
        const preamblePixelBytes = STEGO_PREAMBLE_PIXELS * outChannels;
        if (totalPixelBytes > preamblePixelBytes) {
            const headPixels = await pixelReader.readExact(preamblePixelBytes);
            // Quick F2PS preamble check at 1-bpc on RGB channels
            const magic = new Uint8Array(4);
            let pIdx = 0;
            let ch = 0;
            for (let b = 0; b < 4; b++) {
                let val = 0;
                for (let bit = 0; bit < 8; bit++) {
                    val = (val << 1) | (headPixels[pIdx * outChannels + ch] & 1);
                    ch++;
                    if (ch === 3) { ch = 0; pIdx++; }
                }
                magic[b] = val;
            }
            const isF2ps = magic[0] === 0x46 && magic[1] === 0x32 && magic[2] === 0x50 && magic[3] === 0x53;
            if (!isF2ps) {
                throw new Error('No File2PNG data found in this PNG.');
            }

            if (totalPixelBytes > 512 * 1024 * 1024) {
                throw new Error('Stego carrier pixel buffer exceeds 512 MB browser limit.');
            }

            const allPixels = new Uint8Array(totalPixelBytes);
            allPixels.set(headPixels, 0);
            const rest = await pixelReader.readExact(totalPixelBytes - preamblePixelBytes);
            allPixels.set(rest, preamblePixelBytes);
            await pixelReader.drain();

            const stego = extractLsb(allPixels, outChannels, width, height);
            if (!stego) {
                throw new Error('No File2PNG data found in this PNG.');
            }

            const unpacked = await unpackEnvelope(stego.envelopeBytes, { password });
            const sink = await sinkFactory({
                fileName: unpacked.fileName,
                originalSize: unpacked.originalSize,
                encrypted: unpacked.encrypted,
                mode: 'stego',
            });
            try {
                await sink.write(unpacked.bytes);
                await sink.close();
            } catch (err) {
                await sink.abort?.(err).catch(() => {});
                throw err;
            }

            onProgress?.(100, 'Done');
            return {
                fileName: unpacked.fileName,
                sha256: unpacked.sha256,
                encrypted: unpacked.encrypted,
                compressed: unpacked.compressed,
                originalSize: unpacked.originalSize,
                inputSize,
                outputSize: unpacked.originalSize,
                mode: 'stego',
                bpc: stego.bpc,
                width,
                height,
            };
        }

        throw new Error('No File2PNG data found in this PNG.');
    } catch (err) {
        await pixelReader.cancel(err);
        throw err;
    }
}

async function readChunkListPrefix(file, chunkList, maxBytes) {
    const out = new Uint8Array(maxBytes);
    let filled = 0;
    for (let i = 0; i < chunkList.length && filled < maxBytes; i++) {
        const c = chunkList[i];
        if (c.length === 0) continue;
        const take = Math.min(maxBytes - filled, c.length);
        const ab = await file.slice(c.offset + 8, c.offset + 8 + take).arrayBuffer();
        out.set(new Uint8Array(ab), filled);
        filled += take;
    }
    return out.subarray(0, filled);
}

/**
 * Inspect only the leading metadata/pixels of a PNG file to determine File2PNG mode & encryption
 * before the user clicks Extract. Safe for >2 GB PNGs and non-PNG files (never throws).
 */
export async function probePngEncryption(file) {
    try {
        const size = file?.size ?? 0;
        if (size < 33) return null;

        const sig = new Uint8Array(await file.slice(0, 8).arrayBuffer());
        for (let i = 0; i < 8; i++) {
            if (sig[i] !== PNG_SIGNATURE[i]) return null;
        }

        let offset = 8;
        let ihdrChunk = null;
        let plteChunk = null;
        let trnsChunk = null;
        const idatChunks = [];
        const fpDaChunks = [];
        let fpDaTotalLen = 0;

        while (offset + 12 <= size) {
            const hdr = new Uint8Array(await file.slice(offset, offset + 8).arrayBuffer());
            const hv = new DataView(hdr.buffer, hdr.byteOffset, hdr.byteLength);
            const length = hv.getUint32(0, false);
            if (length > 0x7fffffff || offset + 12 + length > size) return null;
            const type = TEXT_DECODER_ASCII.decode(hdr.subarray(4, 8));
            const chunk = { type, offset, length };

            if (offset === 8) {
                if (type !== 'IHDR' || length !== 13) return null;
                ihdrChunk = chunk;
            } else if (type === CHUNK_TYPE) {
                fpDaChunks.push(chunk);
                fpDaTotalLen += length;
                if (fpDaTotalLen >= HEADER_LEN) {
                    const head12 = await readChunkListPrefix(file, fpDaChunks, HEADER_LEN);
                    const info = inspectEnvelopeHeader(head12);
                    if (info) {
                        return { mode: 'chunk', encrypted: info.encrypted };
                    }
                }
            } else if (type === 'IDAT') {
                idatChunks.push(chunk);
            } else if (type === 'PLTE') {
                plteChunk = chunk;
            } else if (type === 'tRNS') {
                trnsChunk = chunk;
            } else if (type === 'IEND') {
                break;
            }

            offset += 12 + length;
        }

        if (!ihdrChunk || idatChunks.length === 0) return null;

        const ihdr = new Uint8Array(await file.slice(ihdrChunk.offset + 8, ihdrChunk.offset + 21).arrayBuffer());
        const iv = new DataView(ihdr.buffer, ihdr.byteOffset, ihdr.byteLength);
        const width = iv.getUint32(0, false);
        const height = iv.getUint32(4, false);
        const bitDepth = ihdr[8];
        const colorType = ihdr[9];
        const compression = ihdr[10];
        const filterMethod = ihdr[11];
        const interlace = ihdr[12];

        const srcChannelsMap = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
        const srcChannels = srcChannelsMap[colorType];
        if (!srcChannels || width === 0 || height === 0 || bitDepth !== 8 || compression !== 0 || filterMethod !== 0 || interlace !== 0) {
            return null;
        }
        if (colorType === 3 && !plteChunk) return null;

        const outChannels = (colorType === 6 || colorType === 4 || (colorType === 3 && trnsChunk !== null)) ? 4 : 3;
        const srcRowBytes = width * srcChannels;
        const scanlineBytes = srcRowBytes + 1;
        const outRowBytes = width * outChannels;
        const neededPixels = Math.min(width * height, STEGO_PREAMBLE_PIXELS + 32);
        const neededRows = Math.min(height, Math.ceil(neededPixels / width));
        const neededInflated = neededRows * scanlineBytes;

        let plte = null;
        let trns = null;
        if (colorType === 3) {
            plte = new Uint8Array(await file.slice(plteChunk.offset + 8, plteChunk.offset + 8 + plteChunk.length).arrayBuffer());
            if (trnsChunk) {
                trns = new Uint8Array(await file.slice(trnsChunk.offset + 8, trnsChunk.offset + 8 + trnsChunk.length).arrayBuffer());
            }
        }

        const head3 = await readChunkListPrefix(file, idatChunks, 3);
        if (head3.length < 3) return null;
        const isStored =
            (head3[0] & 0x0f) === 8 &&
            (head3[0] >>> 4) <= 7 &&
            (((head3[0] << 8) | head3[1]) % 31) === 0 &&
            (head3[1] & 0x20) === 0 &&
            (head3[2] & 0x06) === 0;

        const inflated = new Uint8Array(neededInflated);
        let filled = 0;

        if (isStored) {
            let idatIdx = 0;
            let idatOff = 0;
            let zState = 'ZLIB_HDR';
            const hdrBuf = new Uint8Array(5);
            let hdrPos = 0;
            let isLastBlock = false;
            let blockRem = 0;

            while (filled < neededInflated && idatIdx < idatChunks.length) {
                const c = idatChunks[idatIdx];
                if (idatOff >= c.length) {
                    idatIdx++;
                    idatOff = 0;
                    continue;
                }
                const end = Math.min(c.length, idatOff + 64 * 1024);
                const slice = new Uint8Array(await file.slice(c.offset + 8 + idatOff, c.offset + 8 + end).arrayBuffer());
                idatOff = end;
                if (idatOff >= c.length) {
                    idatIdx++;
                    idatOff = 0;
                }

                let pos = 0;
                while (pos < slice.length && filled < neededInflated) {
                    if (zState === 'ZLIB_HDR') {
                        const take = Math.min(2 - hdrPos, slice.length - pos);
                        hdrBuf.set(slice.subarray(pos, pos + take), hdrPos);
                        hdrPos += take;
                        pos += take;
                        if (hdrPos === 2) {
                            hdrPos = 0;
                            zState = 'BLOCK_HDR';
                        }
                    } else if (zState === 'BLOCK_HDR') {
                        const take = Math.min(5 - hdrPos, slice.length - pos);
                        hdrBuf.set(slice.subarray(pos, pos + take), hdrPos);
                        hdrPos += take;
                        pos += take;
                        if (hdrPos === 5) {
                            const b0 = hdrBuf[0];
                            if ((b0 & 0x06) !== 0) return null;
                            const blockLen = hdrBuf[1] | (hdrBuf[2] << 8);
                            const nlen = hdrBuf[3] | (hdrBuf[4] << 8);
                            if (((blockLen ^ nlen) & 0xffff) !== 0xffff) return null;
                            isLastBlock = (b0 & 1) !== 0;
                            blockRem = blockLen;
                            hdrPos = 0;
                            zState = blockRem === 0 ? (isLastBlock ? 'DONE' : 'BLOCK_HDR') : 'BLOCK_DATA';
                        }
                    } else if (zState === 'BLOCK_DATA') {
                        const take = Math.min(blockRem, slice.length - pos, neededInflated - filled);
                        inflated.set(slice.subarray(pos, pos + take), filled);
                        filled += take;
                        pos += take;
                        blockRem -= take;
                        if (blockRem === 0) {
                            zState = isLastBlock ? 'DONE' : 'BLOCK_HDR';
                        }
                    } else {
                        break;
                    }
                }
                if (zState === 'DONE') break;
            }
        } else {
            let idatIdx = 0;
            let idatOff = 0;
            const srcStream = new ReadableStream({
                async pull(controller) {
                    while (idatIdx < idatChunks.length) {
                        const c = idatChunks[idatIdx];
                        if (idatOff >= c.length) {
                            idatIdx++;
                            idatOff = 0;
                            continue;
                        }
                        const end = Math.min(c.length, idatOff + 64 * 1024);
                        const ab = await file.slice(c.offset + 8 + idatOff, c.offset + 8 + end).arrayBuffer();
                        idatOff = end;
                        if (idatOff >= c.length) {
                            idatIdx++;
                            idatOff = 0;
                        }
                        controller.enqueue(new Uint8Array(ab));
                        return;
                    }
                    controller.close();
                },
            });
            const reader = srcStream.pipeThrough(new DecompressionStream('deflate')).getReader();
            try {
                while (filled < neededInflated) {
                    const { value, done } = await reader.read();
                    if (done) break;
                    if (value && value.length > 0) {
                        const take = Math.min(neededInflated - filled, value.length);
                        inflated.set(value.subarray(0, take), filled);
                        filled += take;
                    }
                }
            } finally {
                await reader.cancel().catch(() => {});
            }
        }

        if (filled < neededInflated) return null;

        const headPixels = new Uint8Array(neededRows * outRowBytes);
        let prevRow = new Uint8Array(srcRowBytes);
        let currRow = new Uint8Array(srcRowBytes);

        for (let y = 0; y < neededRows; y++) {
            const scanOff = y * scanlineBytes;
            const filterType = inflated[scanOff];
            const rawRow = inflated.subarray(scanOff + 1, scanOff + 1 + srcRowBytes);
            unfilterRow(filterType, rawRow, prevRow, currRow, srcChannels);

            const outOff = y * outRowBytes;
            if (colorType === 6 || colorType === 2) {
                headPixels.set(currRow, outOff);
            } else if (colorType === 0) {
                for (let x = 0; x < width; x++) {
                    const g = currRow[x];
                    const d = outOff + x * 3;
                    headPixels[d] = g;
                    headPixels[d + 1] = g;
                    headPixels[d + 2] = g;
                }
            } else if (colorType === 4) {
                for (let x = 0; x < width; x++) {
                    const g = currRow[x * 2];
                    const a = currRow[x * 2 + 1];
                    const d = outOff + x * 4;
                    headPixels[d] = g;
                    headPixels[d + 1] = g;
                    headPixels[d + 2] = g;
                    headPixels[d + 3] = a;
                }
            } else if (colorType === 3) {
                for (let x = 0; x < width; x++) {
                    const idx = currRow[x];
                    const pOff = idx * 3;
                    const d = outOff + x * outChannels;
                    headPixels[d] = plte[pOff] ?? 0;
                    headPixels[d + 1] = plte[pOff + 1] ?? 0;
                    headPixels[d + 2] = plte[pOff + 2] ?? 0;
                    if (outChannels === 4) {
                        headPixels[d + 3] = idx < trns.length ? trns[idx] : 255;
                    }
                }
            }

            const tmp = prevRow;
            prevRow = currRow;
            currRow = tmp;
        }

        const totalPixelBytes = width * height * outChannels;
        const conv = inspectEnvelopeHeader(headPixels.subarray(0, Math.min(HEADER_LEN, headPixels.length)));
        if (conv && conv.totalLen <= totalPixelBytes) {
            return { mode: 'convert', encrypted: conv.encrypted };
        }

        const stego = probeStegoHeader(headPixels, outChannels);
        if (stego) return stego;

        return { mode: null, encrypted: false };
    } catch {
        return null;
    }
}
