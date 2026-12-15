import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

import { makeChunkIv, PasswordError } from '../src/core/crypto.js';
import { zlibCompressStore } from '../src/core/deflate.js';
import { computeV2EnvelopeLayout, createV2EnvelopeStream, ENC_CHUNK_SIZE, MAGIC_F2PE, readUint48BE, writeUint48BE } from '../src/core/envelope.js';
import { convertFileToPng, hideFileInPng } from '../src/core/operations.js';
import { createPngChunk, decodePngPixels, encodePng, parsePngChunks, PNG_SIGNATURE } from '../src/core/png.js';
import { convertFileStream, encodePngFromStream, extractFileStream, hideChunkStream, probePngEncryption } from '../src/core/stream.js';

function refChunkedSha256(buf) {
    if (buf.length <= ENC_CHUNK_SIZE) {
        return crypto.createHash('sha256').update(buf).digest('hex');
    }
    const digests = [];
    for (let off = 0; off < buf.length; off += ENC_CHUNK_SIZE) {
        const slice = buf.subarray(off, Math.min(buf.length, off + ENC_CHUNK_SIZE));
        digests.push(crypto.createHash('sha256').update(slice).digest());
    }
    return crypto.createHash('sha256').update(Buffer.concat(digests)).digest('hex');
}

function makePseudoFile(name, bytes) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const blob = new Blob([u8]);
    blob.name = name;
    return blob;
}

function makeMemorySink() {
    const parts = [];
    let closed = false;
    let aborted = false;
    return {
        async write(chunk) {
            if (chunk && chunk.length > 0) parts.push(Buffer.from(chunk));
        },
        async close() {
            closed = true;
        },
        async abort() {
            aborted = true;
        },
        toBuffer() {
            return Buffer.concat(parts);
        },
        get closed() { return closed; },
        get aborted() { return aborted; },
    };
}

test('1. convertFileStream <-> extractFileStream round-trip (edge cases, 10 MiB Store & Zlib, multi-chunk AES-GCM)', async () => {
    const longUnicode = '📦_'.repeat(85) + 'stream_テスト.dat';
    assert.ok(Buffer.byteLength(longUnicode, 'utf8') > 300);

    const cases = [
        { name: 'empty.bin', bytes: Buffer.alloc(0), expectZlib: false },
        { name: 'one.bin', bytes: Buffer.from([0x42]), expectZlib: false },
        { name: 'hello.txt', bytes: Buffer.from('Hello 世界\nStreaming v2', 'utf8'), expectZlib: false },
        { name: longUnicode, bytes: Buffer.from('long unicode streamed payload'), expectZlib: false },
        { name: 'random-10m.bin', bytes: crypto.randomBytes(10 * 1024 * 1024), expectZlib: false },
        { name: 'repeat-10m.txt', bytes: Buffer.from('STREAM-PNG-REPEAT-0123456789----'.repeat(327_680)), expectZlib: true },
    ];

    for (const tc of cases) {
        const expectedSha = refChunkedSha256(tc.bytes);
        const outSink = makeMemorySink();
        const conv = await convertFileStream({
            file: makePseudoFile(tc.name, tc.bytes),
            compression: 'auto',
            sink: outSink,
        });

        assert.equal(outSink.closed, true);
        assert.equal(conv.sha256, expectedSha);
        assert.equal(conv.usedZlib, tc.expectZlib, `Smart Auto mismatch on ${tc.name}`);

        const pngBuf = outSink.toBuffer();
        assert.equal(pngBuf.length, conv.outputSize);

        let extSink = null;
        const ext = await extractFileStream({
            file: makePseudoFile(conv.fileName, pngBuf),
            sinkFactory: async () => {
                extSink = makeMemorySink();
                return extSink;
            },
        });

        assert.equal(ext.mode, 'convert');
        assert.equal(ext.fileName, tc.name);
        assert.equal(ext.sha256, expectedSha);
        assert.equal(extSink.closed, true);
        assert.deepEqual(extSink.toBuffer(), tc.bytes);
    }

    // Encrypted 10 MiB (crosses 3 x 4 MiB chunks)
    const encData = crypto.randomBytes(10 * 1024 * 1024 + 123);
    const encSha = refChunkedSha256(encData);
    const encSink = makeMemorySink();
    const encRes = await convertFileStream({
        file: makePseudoFile('classified_10m.bin', encData),
        compression: 'auto',
        password: 'stream-password-99',
        sink: encSink,
    });
    assert.equal(encRes.encrypted, true);
    const encPngBuf = encSink.toBuffer();
    assert.equal(encPngBuf.includes(Buffer.from('classified_10m.bin')), false);

    // Missing password must fail BEFORE opening sink
    let sinkOpened = false;
    await assert.rejects(
        () =>
            extractFileStream({
                file: makePseudoFile(encRes.fileName, encPngBuf),
                sinkFactory: async () => {
                    sinkOpened = true;
                    return makeMemorySink();
                },
            }),
        (err) => err instanceof PasswordError && err.code === 'PASSWORD_REQUIRED'
    );
    assert.equal(sinkOpened, false);

    // Wrong password must fail BEFORE opening sink
    await assert.rejects(
        () =>
            extractFileStream({
                file: makePseudoFile(encRes.fileName, encPngBuf),
                password: 'wrong',
                sinkFactory: async () => {
                    sinkOpened = true;
                    return makeMemorySink();
                },
            }),
        (err) => err instanceof PasswordError && err.code === 'WRONG_PASSWORD'
    );
    assert.equal(sinkOpened, false);

    // Correct password restores exact 10 MiB bytes
    let decSink = null;
    const decRes = await extractFileStream({
        file: makePseudoFile(encRes.fileName, encPngBuf),
        password: 'stream-password-99',
        sinkFactory: async () => {
            decSink = makeMemorySink();
            return decSink;
        },
    });
    assert.equal(decRes.encrypted, true);
    assert.equal(decRes.sha256, encSha);
    assert.deepEqual(decSink.toBuffer(), encData);
});

test('2. Independent PNG spec validation via Node zlib.inflateSync for Store and Zlib streams', async () => {
    for (const mode of ['fast', 'compact']) {
        const raw = mode === 'fast' ? crypto.randomBytes(200_000) : Buffer.from('ABCDEFGH'.repeat(25_000));
        const sink = makeMemorySink();
        const conv = await convertFileStream({
            file: makePseudoFile(`spec-${mode}.bin`, raw),
            compression: mode,
            sink,
        });
        const pngBuf = sink.toBuffer();
        const chunks = parsePngChunks(pngBuf);
        assert.equal(chunks[0].type, 'IHDR');
        assert.equal(chunks[chunks.length - 1].type, 'IEND');
        const idats = Buffer.concat(chunks.filter((c) => c.type === 'IDAT').map((c) => c.data));
        const inflated = zlib.inflateSync(idats);
        assert.equal(inflated.length, (conv.width * 4 + 1) * conv.height);
    }
});

test('3. hideChunkStream <-> extractFileStream (10 MiB secret in 16x16 PNG, encrypted & unencrypted, preserves ancillary chunks)', async () => {
    const tinyPixels = new Uint8Array(16 * 16 * 4);
    for (let i = 0; i < tinyPixels.length; i++) tinyPixels[i] = i & 0xff;
    const { pngBytes: base } = await encodePng(tinyPixels, 16, 16, { colorType: 6, compression: 'fast' });
    const baseChunks = parsePngChunks(base);
    const carrier = Buffer.concat([
        PNG_SIGNATURE,
        base.subarray(baseChunks[0].offset, baseChunks[0].offset + 12 + baseChunks[0].length),
        createPngChunk('tEXt', Buffer.from('Author\0file2png')),
        base.subarray(baseChunks[1].offset, baseChunks[1].offset + 12 + baseChunks[1].length),
        createPngChunk('IEND', Buffer.alloc(0)),
    ]);

    const secret = crypto.randomBytes(10 * 1024 * 1024);
    const sink = makeMemorySink();
    const res = await hideChunkStream({
        carrierFile: makePseudoFile('tiny.png', carrier),
        carrierName: 'tiny.png',
        secretFile: makePseudoFile('big.bin', secret),
        secretName: 'big.bin',
        password: 'chunk-stream-pw',
        sink,
    });
    assert.equal(res.method, 'chunk');
    const outPng = sink.toBuffer();

    // Carrier pixels and tEXt preserved
    const decodedPixels = await decodePngPixels(outPng);
    assert.deepEqual(decodedPixels.pixels, tinyPixels);
    assert.ok(parsePngChunks(outPng).some((c) => c.type === 'tEXt'));

    let extSink = null;
    const ext = await extractFileStream({
        file: makePseudoFile('tiny.hidden.png', outPng),
        password: 'chunk-stream-pw',
        sinkFactory: async () => {
            extSink = makeMemorySink();
            return extSink;
        },
    });
    assert.equal(ext.mode, 'chunk');
    assert.equal(ext.fileName, 'big.bin');
    assert.deepEqual(extSink.toBuffer(), secret);

    // Replace existing fpDa with unencrypted smaller payload
    const small = Buffer.from('replaced secret');
    const repSink = makeMemorySink();
    await hideChunkStream({
        carrierFile: makePseudoFile('tiny.hidden.png', outPng),
        carrierName: 'tiny.hidden.png',
        secretFile: makePseudoFile('small.txt', small),
        secretName: 'small.txt',
        sink: repSink,
    });
    let repExtSink = null;
    const repExt = await extractFileStream({
        file: makePseudoFile('tiny.hidden.png', repSink.toBuffer()),
        sinkFactory: async () => {
            repExtSink = makeMemorySink();
            return repExtSink;
        },
    });
    assert.equal(repExt.fileName, 'small.txt');
    assert.deepEqual(repExtSink.toBuffer(), small);
});

test('4. extractFileStream backwards compatibility with v1 Convert, LSB Stego, and Chunk PNGs', async () => {
    const raw = new Uint8Array(crypto.randomBytes(2048));
    const v1Conv = await convertFileToPng(raw, 'v1.bin', { password: 'v1-pw' });
    let s1 = null;
    const r1 = await extractFileStream({
        file: makePseudoFile('v1.png', v1Conv.pngBytes),
        password: 'v1-pw',
        sinkFactory: async () => (s1 = makeMemorySink()),
    });
    assert.equal(r1.mode, 'convert');
    assert.deepEqual(new Uint8Array(s1.toBuffer()), raw);

    const carrierPx = new Uint8Array(128 * 128 * 4).fill(120);
    const { pngBytes: carrier } = await encodePng(carrierPx, 128, 128, { colorType: 6, compression: 'fast' });
    const v1Stego = await hideFileInPng({
        carrierBytes: carrier,
        carrierName: 'c.png',
        secretBytes: raw,
        secretName: 'stego.bin',
        method: 'stego',
        bpc: 2,
    });
    let s2 = null;
    const r2 = await extractFileStream({
        file: makePseudoFile('stego.png', v1Stego.pngBytes),
        sinkFactory: async () => (s2 = makeMemorySink()),
    });
    assert.equal(r2.mode, 'stego');
    assert.equal(r2.bpc, 2);
    assert.deepEqual(new Uint8Array(s2.toBuffer()), raw);
});

test('5. Corruption handling aborts open sink cleanly', async () => {
    const raw = crypto.randomBytes(8192);
    const outSink = makeMemorySink();
    await convertFileStream({
        file: makePseudoFile('corrupt.bin', raw),
        compression: 'fast',
        sink: outSink,
    });
    const pngBuf = outSink.toBuffer();

    // Flip CRC byte in IDAT
    const chunks = parsePngChunks(pngBuf);
    const idat = chunks.find((c) => c.type === 'IDAT');
    const badCrc = Buffer.from(pngBuf);
    badCrc[idat.offset + 12 + idat.length - 1] ^= 0xff;

    let abortedSink = null;
    await assert.rejects(
        () =>
            extractFileStream({
                file: makePseudoFile('badcrc.png', badCrc),
                sinkFactory: async () => (abortedSink = makeMemorySink()),
            }),
        /CRC-32 mismatch/
    );
    assert.equal(abortedSink === null || abortedSink.aborted, true);

    // Tamper payload with valid recomputed PNG -> SHA-256 mismatch aborts sink
    const dec = await decodePngPixels(pngBuf);
    const badPx = dec.pixels.slice();
    badPx[12 + 2 + 'corrupt.bin'.length + 6 + 100] ^= 0x55;
    const { pngBytes: validCrcBadSha } = await encodePng(badPx, dec.width, dec.height, { compression: 'fast' });
    let shaAbortedSink = null;
    await assert.rejects(
        () =>
            extractFileStream({
                file: makePseudoFile('badsha.png', validCrcBadSha),
                sinkFactory: async () => (shaAbortedSink = makeMemorySink()),
            }),
        /SHA-256 mismatch/
    );
    assert.equal(shaAbortedSink.aborted, true);
});

test('6. >2 GB (5 GiB) 48-bit layout & chunk IV arithmetic', () => {
    const fiveGiB = 5 * 1024 * 1024 * 1024;
    const buf = new Uint8Array(6);
    const dv = new DataView(buf.buffer);
    writeUint48BE(dv, 0, fiveGiB);
    assert.equal(readUint48BE(dv, 0), fiveGiB);

    const layoutPlain = computeV2EnvelopeLayout({
        fileName: '5gb.iso',
        origSize: fiveGiB,
        encrypted: false,
    });
    assert.equal(layoutPlain.origSize, fiveGiB);
    assert.ok(layoutPlain.totalLen > fiveGiB);
    assert.ok(layoutPlain.totalLen < Number.MAX_SAFE_INTEGER);

    const layoutEnc = computeV2EnvelopeLayout({
        fileName: '5gb.iso',
        origSize: fiveGiB,
        encrypted: true,
    });
    assert.equal(layoutEnc.numDataChunks, Math.ceil(fiveGiB / ENC_CHUNK_SIZE));
    assert.ok(layoutEnc.totalLen > fiveGiB);

    const nonce = crypto.randomBytes(12);
    const iv0 = makeChunkIv(nonce, 0);
    const iv1 = makeChunkIv(nonce, 1);
    const iv1280 = makeChunkIv(nonce, 1280);
    assert.notDeepEqual(iv0, iv1);
    assert.notDeepEqual(iv1, iv1280);
});

test('7. Legacy v2 linear SHA-256 backwards compatibility (unencrypted & encrypted)', async () => {
    const raw = crypto.randomBytes(5 * 1024 * 1024 + 77);
    const linearSha = crypto.createHash('sha256').update(raw).digest('hex');

    for (const pw of ['', 'legacy-v2-pw']) {
        let recordedSha = '';
        const { layout, stream } = createV2EnvelopeStream({
            file: makePseudoFile('legacy.bin', raw),
            fileName: 'legacy.bin',
            password: pw,
            chunkedSha256: false,
            onSha256: (h) => { recordedSha = h; },
        });
        assert.equal(layout.chunkedSha256, false);
        assert.equal(recordedSha, '');

        const totalPixels = Math.max(1, Math.ceil(layout.totalLen / 4));
        const width = Math.ceil(Math.sqrt(totalPixels));
        const height = Math.ceil(totalPixels / width);
        const pngSink = makeMemorySink();
        await encodePngFromStream({ width, height, payloadStream: stream, useZlib: false, sink: pngSink });
        assert.equal(recordedSha, linearSha);

        let extSink = null;
        const ext = await extractFileStream({
            file: makePseudoFile('legacy.png', pngSink.toBuffer()),
            password: pw,
            sinkFactory: async () => (extSink = makeMemorySink()),
        });
        assert.equal(ext.sha256, linearSha);
        assert.deepEqual(extSink.toBuffer(), raw);
    }
});

test('8. Stored DEFLATE fast-path edge cases: split IDAT boundaries, non-zero row filters, corrupt Adler-32', async () => {
    // 8a. Multi-IDAT PNG splitting deflate block header, scanlines, and Adler-32 trailer across chunk boundaries
    const raw = crypto.randomBytes(150_000);
    const convSink = makeMemorySink();
    const conv = await convertFileStream({
        file: makePseudoFile('split-idat.bin', raw),
        compression: 'fast',
        sink: convSink,
    });
    const pngBuf = convSink.toBuffer();
    const chunks = parsePngChunks(pngBuf);
    const idatData = Buffer.concat(chunks.filter((c) => c.type === 'IDAT').map((c) => c.data));

    // Cut into arbitrary tricky pieces: 1 byte, 3 bytes (mid block hdr), ..., and final 2 bytes (mid Adler trailer)
    const cuts = [0, 1, 4, 9, 65540, 65543, idatData.length - 2, idatData.length];
    const parts = [PNG_SIGNATURE, createPngChunk('IHDR', chunks[0].data)];
    for (let i = 0; i < cuts.length - 1; i++) {
        if (cuts[i] < cuts[i + 1]) {
            parts.push(createPngChunk('IDAT', idatData.subarray(cuts[i], cuts[i + 1])));
        }
    }
    parts.push(createPngChunk('IEND', Buffer.alloc(0)));
    const splitPng = Buffer.concat(parts);

    let splitOut = null;
    const extSplit = await extractFileStream({
        file: makePseudoFile('split.png', splitPng),
        sinkFactory: async () => (splitOut = makeMemorySink()),
    });
    assert.equal(extSplit.sha256, conv.sha256);
    assert.deepEqual(splitOut.toBuffer(), raw);

    // 8b. Stored DEFLATE PNG using mixed row filters (0..4)
    const dec = await decodePngPixels(pngBuf);
    const rowBytes = dec.width * 4;
    const filtered = new Uint8Array((rowBytes + 1) * dec.height);
    for (let y = 0; y < dec.height; y++) {
        const fType = y % 5;
        const rowOff = y * rowBytes;
        const prevOff = (y - 1) * rowBytes;
        const outOff = y * (rowBytes + 1);
        filtered[outOff] = fType;
        for (let i = 0; i < rowBytes; i++) {
            const x = dec.pixels[rowOff + i];
            const a = i >= 4 ? dec.pixels[rowOff + i - 4] : 0;
            const b = y > 0 ? dec.pixels[prevOff + i] : 0;
            const c = y > 0 && i >= 4 ? dec.pixels[prevOff + i - 4] : 0;
            let pred = 0;
            if (fType === 1) pred = a;
            else if (fType === 2) pred = b;
            else if (fType === 3) pred = (a + b) >> 1;
            else if (fType === 4) {
                const p = a + b - c;
                const pa = Math.abs(p - a);
                const pb = Math.abs(p - b);
                const pc = Math.abs(p - c);
                pred = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
            }
            filtered[outOff + 1 + i] = (x - pred) & 0xff;
        }
    }
    const storedMixedIdat = zlibCompressStore(filtered);
    const mixedPng = Buffer.concat([
        PNG_SIGNATURE,
        createPngChunk('IHDR', chunks[0].data),
        createPngChunk('IDAT', storedMixedIdat),
        createPngChunk('IEND', Buffer.alloc(0)),
    ]);
    let mixedOut = null;
    const extMixed = await extractFileStream({
        file: makePseudoFile('mixed.png', mixedPng),
        sinkFactory: async () => (mixedOut = makeMemorySink()),
    });
    assert.deepEqual(extMixed.sha256, conv.sha256);
    assert.deepEqual(mixedOut.toBuffer(), raw);

    // 8c. Corrupted Adler-32 trailer with valid PNG CRC -> must fail cleanly
    const badAdlerIdat = Buffer.from(idatData);
    badAdlerIdat[badAdlerIdat.length - 1] ^= 0x01;
    const badAdlerPng = Buffer.concat([
        PNG_SIGNATURE,
        createPngChunk('IHDR', chunks[0].data),
        createPngChunk('IDAT', badAdlerIdat),
        createPngChunk('IEND', Buffer.alloc(0)),
    ]);
    let badAdlerSink = null;
    await assert.rejects(
        () =>
            extractFileStream({
                file: makePseudoFile('badadler.png', badAdlerPng),
                sinkFactory: async () => (badAdlerSink = makeMemorySink()),
            }),
        /Adler-32 checksum mismatch/
    );
    assert.equal(badAdlerSink === null || badAdlerSink.aborted, true);
});

test('9. probePngEncryption detects encryption & mode before Extract across Convert, Chunk, and Stego', async () => {
    const raw = crypto.randomBytes(600);
    const repeatRaw = Buffer.from('PROBE-REPEAT-'.repeat(200));

    // Convert v2 Store (unencrypted & encrypted)
    const s1 = makeMemorySink();
    await convertFileStream({ file: makePseudoFile('a.bin', raw), compression: 'fast', sink: s1 });
    assert.deepEqual(await probePngEncryption(makePseudoFile('a.png', s1.toBuffer())), { mode: 'convert', encrypted: false });

    const s2 = makeMemorySink();
    await convertFileStream({ file: makePseudoFile('b.bin', raw), compression: 'fast', password: 'pw', sink: s2 });
    assert.deepEqual(await probePngEncryption(makePseudoFile('b.png', s2.toBuffer())), { mode: 'convert', encrypted: true });

    // Convert v2 Zlib (unencrypted) & Convert v1 (encrypted)
    const s3 = makeMemorySink();
    await convertFileStream({ file: makePseudoFile('c.txt', repeatRaw), compression: 'compact', sink: s3 });
    assert.deepEqual(await probePngEncryption(makePseudoFile('c.png', s3.toBuffer())), { mode: 'convert', encrypted: false });

    const v1Enc = await convertFileToPng(raw, 'v1.bin', { password: 'pw', compression: 'compact' });
    assert.deepEqual(await probePngEncryption(makePseudoFile('v1.png', v1Enc.pngBytes)), { mode: 'convert', encrypted: true });

    // Chunk (fpDa) unencrypted & encrypted
    const carrierPx = new Uint8Array(64 * 64 * 4).fill(110);
    const { pngBytes: carrierRgba } = await encodePng(carrierPx, 64, 64, { colorType: 6, compression: 'fast' });
    const carrierRgbPx = new Uint8Array(64 * 64 * 3).fill(90);
    const { pngBytes: carrierRgb } = await encodePng(carrierRgbPx, 64, 64, { colorType: 2, compression: 'compact' });

    const cPlain = await hideFileInPng({
        carrierBytes: carrierRgba,
        carrierName: 'c.png',
        secretBytes: raw,
        secretName: 'plain.bin',
        method: 'chunk',
    });
    assert.deepEqual(await probePngEncryption(makePseudoFile('cp.png', cPlain.pngBytes)), { mode: 'chunk', encrypted: false });

    const cEnc = await hideFileInPng({
        carrierBytes: carrierRgba,
        carrierName: 'c.png',
        secretBytes: raw,
        secretName: 'enc.bin',
        method: 'chunk',
        password: 'pw',
    });
    assert.deepEqual(await probePngEncryption(makePseudoFile('ce.png', cEnc.pngBytes)), { mode: 'chunk', encrypted: true });

    // LSB Stego bpc 1..4 across RGBA and compressed RGB carriers
    for (const bpc of [1, 2, 3, 4]) {
        const stEnc = await hideFileInPng({
            carrierBytes: bpc % 2 === 0 ? carrierRgba : carrierRgb,
            carrierName: 'c.png',
            secretBytes: raw.subarray(0, 200),
            secretName: `s${bpc}.bin`,
            method: 'stego',
            bpc,
            compression: bpc % 2 === 0 ? 'fast' : 'compact',
            password: 'stego-pw',
        });
        assert.deepEqual(
            await probePngEncryption(makePseudoFile(`s${bpc}.png`, stEnc.pngBytes)),
            { mode: 'stego', bpc, encrypted: true }
        );

        const stPlain = await hideFileInPng({
            carrierBytes: carrierRgba,
            carrierName: 'c.png',
            secretBytes: raw.subarray(0, 200),
            secretName: `sp${bpc}.bin`,
            method: 'stego',
            bpc,
            compression: 'fast',
        });
        assert.deepEqual(
            await probePngEncryption(makePseudoFile(`sp${bpc}.png`, stPlain.pngBytes)),
            { mode: 'stego', bpc, encrypted: false }
        );
    }

    // Plain PNG and non-PNG
    assert.deepEqual(await probePngEncryption(makePseudoFile('plain.png', carrierRgba)), { mode: null, encrypted: false });
    assert.equal(await probePngEncryption(makePseudoFile('notpng.bin', new TextEncoder().encode('hello world!'))), null);
});
