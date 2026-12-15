import { hideFileInPng } from './core/operations.js';
import { decodePngPixels, isPngBytes } from './core/png.js';
import { maxStegoCapacity } from './core/stego.js';
import { convertFileStream, extractFileStream, hideChunkStream } from './core/stream.js';

const pendingAcks = new Map();
let nextSeq = 1;

function waitForMainReply(key) {
    return new Promise((resolve, reject) => {
        pendingAcks.set(key, { resolve, reject });
    });
}

function formatFriendlyError(err) {
    if (!err) return 'Unknown error';
    if (err.name === 'NotReadableError') {
        return 'Cannot read file (moved, modified on disk, locked, or a folder).';
    }
    if (err.name === 'QuotaExceededError') {
        return 'Not enough disk space or browser memory for output.';
    }
    if (err.name === 'RangeError') {
        return 'File exceeds in-memory buffer limit; use Chrome/Edge disk streaming.';
    }
    if (err.name === 'SecurityError') {
        return 'Browser blocked file access or Web Crypto.';
    }
    return err.message || String(err);
}

function createBlobSink() {
    const parts = [];
    let closed = false;
    return {
        async write(chunk, owned = false) {
            if (chunk && chunk.length > 0) parts.push(owned ? chunk : chunk.slice());
        },
        async close() {
            closed = true;
        },
        async abort() {
            parts.length = 0;
        },
        toBlob(type = '') {
            if (!closed) throw new Error('Output stream did not complete.');
            return new Blob(parts, type ? { type } : undefined);
        },
    };
}

function createDiskSink(jobId) {
    const MAX_IN_FLIGHT = 3;
    let closed = false;
    let inFlightCount = 0;
    let writeError = null;
    const slotWaiters = [];
    const drainWaiters = [];

    const wakeSlots = () => {
        while (slotWaiters.length > 0 && inFlightCount < MAX_IN_FLIGHT) {
            slotWaiters.shift().resolve();
        }
    };

    const wakeDrain = () => {
        if (inFlightCount === 0) {
            while (drainWaiters.length > 0) {
                drainWaiters.shift().resolve();
            }
        }
    };

    return {
        async write(chunk, owned = false) {
            if (!chunk || chunk.length === 0) return;
            if (writeError) throw writeError;
            while (inFlightCount >= MAX_IN_FLIGHT) {
                await new Promise((resolve, reject) => slotWaiters.push({ resolve, reject }));
                if (writeError) throw writeError;
            }
            const seq = nextSeq++;
            const isTransferable =
                owned && chunk.byteOffset === 0 && chunk.byteLength === chunk.buffer.byteLength;
            const payload = isTransferable ? chunk : chunk.slice();
            inFlightCount++;
            waitForMainReply(`w:${jobId}:${seq}`).then(
                () => {
                    inFlightCount--;
                    wakeSlots();
                    wakeDrain();
                },
                (err) => {
                    if (!writeError) writeError = err;
                    inFlightCount--;
                    while (slotWaiters.length > 0) slotWaiters.shift().reject(writeError);
                    while (drainWaiters.length > 0) drainWaiters.shift().reject(writeError);
                }
            );
            self.postMessage(
                { type: 'write-chunk', id: jobId, seq, buffer: payload.buffer },
                [payload.buffer]
            );
        },
        async close() {
            if (closed) return;
            while (inFlightCount > 0) {
                if (writeError) throw writeError;
                await new Promise((resolve, reject) => drainWaiters.push({ resolve, reject }));
            }
            if (writeError) throw writeError;
            closed = true;
            const ack = waitForMainReply(`c:${jobId}`);
            self.postMessage({ type: 'close-disk-sink', id: jobId });
            await ack;
        },
        async abort(err) {
            const abortErr = err || writeError || new Error('Write aborted');
            if (!writeError) writeError = abortErr;
            while (slotWaiters.length > 0) slotWaiters.shift().reject(abortErr);
            while (drainWaiters.length > 0) drainWaiters.shift().reject(abortErr);
            self.postMessage({
                type: 'abort-disk-sink',
                id: jobId,
                message: formatFriendlyError(abortErr),
            });
        },
    };
}

async function decodeNonPngCarrier(bytes) {
    if (typeof createImageBitmap !== 'function' || typeof OffscreenCanvas !== 'function') {
        throw new Error('Decoding non-PNG carrier images requires createImageBitmap and OffscreenCanvas.');
    }
    const blob = new Blob([bytes]);
    const bitmap = await createImageBitmap(blob);
    try {
        const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
        const ctx = canvas.getContext('2d');
        if (!ctx) throw new Error('Failed to create 2D OffscreenCanvas context.');
        ctx.drawImage(bitmap, 0, 0);
        const imageData = ctx.getImageData(0, 0, bitmap.width, bitmap.height);
        return {
            width: bitmap.width,
            height: bitmap.height,
            channels: 4,
            pixels: new Uint8Array(imageData.data.buffer),
        };
    } finally {
        bitmap.close();
    }
}

async function readCarrierPngHeader(file) {
    const head = new Uint8Array(await file.slice(0, 24).arrayBuffer());
    if (!isPngBytes(head)) return { isPng: false, width: 0, height: 0 };
    if (head.length >= 24 && head[12] === 0x49 && head[13] === 0x48 && head[14] === 0x44 && head[15] === 0x52) {
        const hv = new DataView(head.buffer, head.byteOffset, head.byteLength);
        return { isPng: true, width: hv.getUint32(16, false), height: hv.getUint32(20, false) };
    }
    return { isPng: true, width: 0, height: 0 };
}

self.onmessage = async (event) => {
    const msg = event.data;
    if (!msg) return;

    if (msg.type === 'write-ack') {
        const key = `w:${msg.id}:${msg.seq}`;
        const p = pendingAcks.get(key);
        if (p) {
            pendingAcks.delete(key);
            if (msg.error) p.reject(new Error(msg.error));
            else p.resolve();
        }
        return;
    }

    if (msg.type === 'close-ack') {
        const key = `c:${msg.id}`;
        const p = pendingAcks.get(key);
        if (p) {
            pendingAcks.delete(key);
            if (msg.error) p.reject(new Error(msg.error));
            else p.resolve();
        }
        return;
    }

    if (msg.type === 'sink-ready') {
        const key = `o:${msg.id}`;
        const p = pendingAcks.get(key);
        if (p) {
            pendingAcks.delete(key);
            if (msg.error) p.reject(new Error(msg.error));
            else p.resolve();
        }
        return;
    }

    const { type, id, sinkMode = 'blob' } = msg;
    let lastPct = -1;
    let lastStatus = '';
    const onProgress = (percent, status) => {
        if (percent === lastPct && status === lastStatus) return;
        lastPct = percent;
        lastStatus = status;
        self.postMessage({ type: 'progress', id, percent, status });
    };

    try {
        if (type === 'convert') {
            const sink = sinkMode === 'disk' ? createDiskSink(id) : createBlobSink();
            const result = await convertFileStream({
                file: msg.file,
                compression: msg.compression,
                password: msg.password,
                sink,
                onProgress,
            });
            const blob = sinkMode === 'blob' ? sink.toBlob('image/png') : null;
            self.postMessage({ type: 'done', id, result, blob, diskSaved: sinkMode === 'disk' });
            return;
        }

        if (type === 'hide') {
            const { carrierFile, secretFile, method, bpc, compression, password } = msg;
            const carrierHdr = await readCarrierPngHeader(carrierFile);
            const secretSize = secretFile.size ?? 0;

            const useStreamingChunk =
                carrierHdr.isPng &&
                (method === 'chunk' ||
                    (method === 'auto' &&
                        carrierHdr.width > 0 &&
                        secretSize > maxStegoCapacity(carrierHdr.width, carrierHdr.height, 4)));

            if (useStreamingChunk) {
                const sink = sinkMode === 'disk' ? createDiskSink(id) : createBlobSink();
                const result = await hideChunkStream({
                    carrierFile,
                    carrierName: carrierFile.name,
                    secretFile,
                    secretName: secretFile.name,
                    password,
                    sink,
                    onProgress,
                });
                const blob = sinkMode === 'blob' ? sink.toBlob('image/png') : null;
                self.postMessage({ type: 'done', id, result, blob, diskSaved: sinkMode === 'disk' });
                return;
            }

            if (secretSize > 1024 * 1024 * 1024) {
                throw new Error('LSB Stego and non-PNG carriers require <= 1 GB secret files; use a PNG carrier with Chunk mode for larger files.');
            }

            onProgress(10, 'Reading carrier & secret...');
            const [carrierBuf, secretBuf] = await Promise.all([
                carrierFile.arrayBuffer(),
                secretFile.arrayBuffer(),
            ]);
            const carrierBytes = new Uint8Array(carrierBuf);
            const secretBytes = new Uint8Array(secretBuf);
            const carrierDecoded = carrierHdr.isPng
                ? await decodePngPixels(carrierBytes)
                : await decodeNonPngCarrier(carrierBytes);

            const result = await hideFileInPng({
                carrierBytes,
                carrierName: carrierFile.name,
                carrierDecoded,
                secretBytes,
                secretName: secretFile.name,
                method,
                bpc,
                compression,
                password,
                onProgress,
            });

            const sink = sinkMode === 'disk' ? createDiskSink(id) : createBlobSink();
            await sink.write(result.pngBytes, true);
            await sink.close();
            const blob = sinkMode === 'blob' ? sink.toBlob('image/png') : null;
            const { pngBytes: _, ...meta } = result;
            self.postMessage({ type: 'done', id, result: meta, blob, diskSaved: sinkMode === 'disk' });
            return;
        }

        if (type === 'extract') {
            let blobSink = null;
            let openedDisk = false;

            const sinkFactory = async ({ fileName, originalSize }) => {
                if (sinkMode === 'disk') {
                    const ready = waitForMainReply(`o:${id}`);
                    self.postMessage({ type: 'open-disk-sink', id, fileName, originalSize });
                    await ready;
                    openedDisk = true;
                    return createDiskSink(id);
                }
                blobSink = createBlobSink();
                return blobSink;
            };

            const result = await extractFileStream({
                file: msg.file,
                password: msg.password,
                sinkFactory,
                onProgress,
            });

            const blob = sinkMode === 'blob' && blobSink ? blobSink.toBlob() : null;
            self.postMessage({ type: 'done', id, result, blob, diskSaved: openedDisk });
        }
    } catch (err) {
        self.postMessage({
            type: 'error',
            id,
            message: formatFriendlyError(err),
            code: err?.code || null,
        });
    }
};
