import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

import { adler32Update, crc32Finalize, crc32Update, crc8, hexFromBytes, Sha256 } from '../src/core/checksums.js';
import { decryptBytes, encryptBytes, PasswordError } from '../src/core/crypto.js';
import { zlibCompressStore } from '../src/core/deflate.js';
import { sanitizeFileName, MAGIC_F2PE, ENVELOPE_VERSION, writeUint48BE } from '../src/core/envelope.js';
import { convertFileToPng, extractFromPng, hideFileInPng } from '../src/core/operations.js';
import { createPngChunk, decodePngPixels, encodePng, parsePngChunks, PNG_SIGNATURE } from '../src/core/png.js';
import { embedLsb, extractLsb, maxStegoCapacity, STEGO_PREAMBLE_PIXELS } from '../src/core/stego.js';

function refCrc32(buf) {
    let crc = 0xffffffff;
    for (let i = 0; i < buf.length; i++) {
        crc ^= buf[i];
        for (let k = 0; k < 8; k++) {
            crc = (crc & 1) ? (0xedb88320 ^ (crc >>> 1)) : (crc >>> 1);
        }
    }
    return (crc ^ 0xffffffff) >>> 0;
}

function buildFilteredPng(rgba, width, height, filterType) {
    const rowBytes = width * 4;
    const filtered = Buffer.alloc((rowBytes + 1) * height);

    for (let y = 0; y < height; y++) {
        const rowOff = y * rowBytes;
        const prevOff = (y - 1) * rowBytes;
        const outOff = y * (rowBytes + 1);
        filtered[outOff] = filterType;

        for (let i = 0; i < rowBytes; i++) {
            const x = rgba[rowOff + i];
            const a = i >= 4 ? rgba[rowOff + i - 4] : 0;
            const b = y > 0 ? rgba[prevOff + i] : 0;
            const c = y > 0 && i >= 4 ? rgba[prevOff + i - 4] : 0;

            let pred = 0;
            if (filterType === 1) pred = a;
            else if (filterType === 2) pred = b;
            else if (filterType === 3) pred = (a + b) >> 1;
            else if (filterType === 4) {
                const p = a + b - c;
                const pa = Math.abs(p - a);
                const pb = Math.abs(p - b);
                const pc = Math.abs(p - c);
                pred = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
            }
            filtered[outOff + 1 + i] = (x - pred) & 0xff;
        }
    }

    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(width, 0);
    ihdr.writeUInt32BE(height, 4);
    ihdr[8] = 8;
    ihdr[9] = 6;
    const compressed = zlib.deflateSync(filtered);
    return new Uint8Array(Buffer.concat([
        PNG_SIGNATURE,
        createPngChunk('IHDR', ihdr),
        createPngChunk('IDAT', compressed),
        createPngChunk('IEND', Buffer.alloc(0)),
    ]));
}

test('1. Checksums & Crypto: Slicing-by-8 CRC-32, Adler-32, Sha256 fallback, AES-256-GCM', async () => {
    const sample = crypto.randomBytes(70_003);
    assert.equal(crc32Finalize(crc32Update(sample)), refCrc32(sample));

    // Adler-32 matches zlib.deflateSync trailer
    const store = zlibCompressStore(sample);
    const inflated = zlib.inflateSync(store);
    assert.deepEqual(inflated, sample);
    const expectedAdler = Buffer.from(store).readUInt32BE(store.length - 4);
    assert.equal(adler32Update(sample), expectedAdler);
    assert.equal(zlib.inflateSync(zlibCompressStore(new Uint8Array(0))).length, 0);

    // CRC-8 deterministic
    assert.notEqual(crc8(new Uint8Array([1, 2, 3])), crc8(new Uint8Array([1, 2, 4])));

    // Pure-JS Sha256 matches node:crypto
    const jsSha = hexFromBytes(new Sha256().update(sample.subarray(0, 1234)).update(sample.subarray(1234)).digest());
    const nodeSha = crypto.createHash('sha256').update(sample).digest('hex');
    assert.equal(jsSha, nodeSha);

    // AES-256-GCM encrypt/decrypt, missing/wrong password, AAD tamper
    const aad = new Uint8Array([1, 2, 3, 4, 5, 6]);
    const plain = new TextEncoder().encode('Top secret bytes');
    const enc = await encryptBytes(plain, 'hunter2', aad);
    const dec = await decryptBytes(enc, 'hunter2', aad);
    assert.deepEqual(dec, plain);

    await assert.rejects(
        () => decryptBytes(enc, '', aad),
        (err) => err instanceof PasswordError && err.code === 'PASSWORD_REQUIRED'
    );
    await assert.rejects(
        () => decryptBytes(enc, 'wrong-pass', aad),
        (err) => err instanceof PasswordError && err.code === 'WRONG_PASSWORD'
    );
    const badAad = aad.slice();
    badAad[0] ^= 0xff;
    await assert.rejects(
        () => decryptBytes(enc, 'hunter2', badAad),
        (err) => err instanceof PasswordError && err.code === 'WRONG_PASSWORD'
    );
});

test('2. Convert <-> Extract round-trip (edge cases, Smart Auto, and encryption)', async () => {
    const longUnicode = '🔒_'.repeat(85) + 'report_日本語.dat';
    assert.ok(Buffer.byteLength(longUnicode, 'utf8') > 300);

    const cases = [
        { name: 'empty.bin', bytes: new Uint8Array(0), compress: 'auto', expectZlib: false },
        { name: 'one.bin', bytes: new Uint8Array([0x7f]), compress: 'auto', expectZlib: false },
        { name: 'hello.txt', bytes: new TextEncoder().encode('Hello 世界\nLine 2'), compress: 'auto', expectZlib: false },
        { name: longUnicode, bytes: new TextEncoder().encode('unicode filename payload'), compress: 'auto', expectZlib: true },
        { name: 'random-2m.bin', bytes: new Uint8Array(crypto.randomBytes(2 * 1024 * 1024)), compress: 'auto', expectZlib: false },
        { name: 'repeat-2m.txt', bytes: new Uint8Array(Buffer.from('REPEAT-BLOCK-0123456789-'.repeat(90_000))), compress: 'auto', expectZlib: true },
    ];

    for (const tc of cases) {
        const expectedSha = crypto.createHash('sha256').update(tc.bytes).digest('hex');
        const conv = await convertFileToPng(tc.bytes, tc.name, { compression: tc.compress });
        assert.equal(conv.sha256, expectedSha);
        assert.equal(conv.usedZlib, tc.expectZlib, `Smart Auto mismatch on ${tc.name}`);

        const ext = await extractFromPng(conv.pngBytes);
        assert.equal(ext.mode, 'convert');
        assert.equal(ext.fileName, tc.name);
        assert.equal(ext.sha256, expectedSha);
        assert.deepEqual(ext.bytes, tc.bytes);
    }

    // Encrypted Convert: filename must not appear in plaintext PNG pixels
    const secretName = 'ultra_secret_filename_check.txt';
    const secretData = new TextEncoder().encode('Secret payload body');
    const encConv = await convertFileToPng(secretData, secretName, { password: 'pw123', compression: 'fast' });
    assert.equal(encConv.encrypted, true);
    assert.equal(Buffer.from(encConv.pngBytes).includes(Buffer.from(secretName)), false);

    await assert.rejects(
        () => extractFromPng(encConv.pngBytes),
        (err) => err instanceof PasswordError && err.code === 'PASSWORD_REQUIRED'
    );
    const decExt = await extractFromPng(encConv.pngBytes, { password: 'pw123' });
    assert.equal(decExt.fileName, secretName);
    assert.equal(decExt.encrypted, true);
    assert.deepEqual(decExt.bytes, secretData);
});

test('3. Independent PNG spec validation via Node zlib.inflateSync', async () => {
    const payload = new Uint8Array(crypto.randomBytes(250_000));
    const conv = await convertFileToPng(payload, 'spec.bin', { compression: 'auto' });

    const chunks = parsePngChunks(conv.pngBytes);
    assert.equal(chunks[0].type, 'IHDR');
    assert.equal(chunks[chunks.length - 1].type, 'IEND');
    assert.equal(chunks[chunks.length - 1].length, 0);

    const idats = Buffer.concat(chunks.filter((c) => c.type === 'IDAT').map((c) => c.data));
    const inflated = zlib.inflateSync(idats);
    assert.equal(inflated.length, (conv.width * 4 + 1) * conv.height);
});

test('4. Hide (LSB Stego 1-4 bpc) <-> Extract across RGB/RGBA, 5 PNG filters, and encryption', async () => {
    const width = 128;
    const height = 128;
    const rgbaPixels = new Uint8Array(width * height * 4);
    for (let i = 0; i < rgbaPixels.length; i += 4) {
        rgbaPixels[i] = (i * 3) & 0xff;
        rgbaPixels[i + 1] = (i * 5) & 0xff;
        rgbaPixels[i + 2] = (i * 7) & 0xff;
        rgbaPixels[i + 3] = 200; // non-255 alpha must remain untouched
    }
    const rgbPixels = new Uint8Array(width * height * 3);
    for (let i = 0; i < rgbPixels.length; i++) rgbPixels[i] = (i * 11) & 0xff;

    const rgbaCarrier = (await encodePng(rgbaPixels, width, height, { colorType: 6, compression: 'fast' })).pngBytes;
    const rgbCarrier = (await encodePng(rgbPixels, width, height, { colorType: 2, compression: 'fast' })).pngBytes;
    const secret = new Uint8Array(crypto.randomBytes(1200));

    for (const bpc of [1, 2, 3, 4]) {
        const resRgba = await hideFileInPng({
            carrierBytes: rgbaCarrier,
            carrierName: 'carrier.png',
            secretBytes: secret,
            secretName: `secret-${bpc}.bin`,
            method: 'stego',
            bpc,
            compression: 'fast',
        });
        assert.equal(resRgba.method, 'stego');
        assert.equal(resRgba.bpc, bpc);

        // Verify Alpha channel untouched
        const stegoDecoded = await decodePngPixels(resRgba.pngBytes);
        for (let i = 3; i < stegoDecoded.pixels.length; i += 4) {
            assert.equal(stegoDecoded.pixels[i], 200);
        }

        const extracted = await extractFromPng(resRgba.pngBytes);
        assert.equal(extracted.mode, 'stego');
        assert.equal(extracted.bpc, bpc);
        assert.equal(extracted.fileName, `secret-${bpc}.bin`);
        assert.deepEqual(extracted.bytes, secret);

        const resRgb = await hideFileInPng({
            carrierBytes: rgbCarrier,
            carrierName: 'rgb.png',
            secretBytes: secret,
            secretName: `rgb-${bpc}.bin`,
            method: 'stego',
            bpc,
            compression: 'fast',
        });
        const extRgb = await extractFromPng(resRgb.pngBytes);
        assert.equal(extRgb.bpc, bpc);
        assert.deepEqual(extRgb.bytes, secret);
    }

    // Overflow rejection
    const tooBig = new Uint8Array(maxStegoCapacity(width, height, 1) + 1);
    await assert.rejects(
        () =>
            hideFileInPng({
                carrierBytes: rgbaCarrier,
                carrierName: 'carrier.png',
                secretBytes: tooBig,
                secretName: 'big.bin',
                method: 'stego',
                bpc: 1,
                compression: 'fast',
            }),
        /exceeds 1-bpc carrier capacity/
    );

    // Survival across all 5 PNG row filters + password encryption
    const encHide = await hideFileInPng({
        carrierBytes: rgbaCarrier,
        carrierName: 'carrier.png',
        secretBytes: secret,
        secretName: 'stego-secret.bin',
        method: 'stego',
        bpc: 2,
        password: 'stego-pass',
    });
    const decoded = await decodePngPixels(encHide.pngBytes);
    for (let filter = 0; filter <= 4; filter++) {
        const refiltered = buildFilteredPng(decoded.pixels, decoded.width, decoded.height, filter);
        const ext = await extractFromPng(refiltered, { password: 'stego-pass' });
        assert.equal(ext.mode, 'stego');
        assert.equal(ext.encrypted, true);
        assert.deepEqual(ext.bytes, secret);
    }

    // Auto method picks lowest fitting bpc (1 -> 2 -> chunk)
    const auto1 = await hideFileInPng({
        carrierBytes: rgbaCarrier,
        carrierName: 'carrier.png',
        secretBytes: new Uint8Array(crypto.randomBytes(500)),
        secretName: 'small.bin',
        method: 'auto',
        compression: 'fast',
    });
    assert.equal(auto1.method, 'stego');
    assert.equal(auto1.bpc, 1);

    const cap1 = maxStegoCapacity(width, height, 1);
    const auto2 = await hideFileInPng({
        carrierBytes: rgbaCarrier,
        carrierName: 'carrier.png',
        secretBytes: new Uint8Array(crypto.randomBytes(cap1 + 100)),
        secretName: 'mid.bin',
        method: 'auto',
        compression: 'fast',
    });
    assert.equal(auto2.method, 'stego');
    assert.equal(auto2.bpc, 2);

    // Bit-exact equivalence between unrolled LSB packer and scalar reference across bpc 1..4, ch 3..4, lengths 0..32
    const refWriteBits = (pixels, channels, startPixel, data, bpcVal) => {
        const lowMask = (1 << bpcVal) - 1;
        const clearMask = (~lowMask) & 0xff;
        let pixelIdx = startPixel;
        let ch = 0;
        let bitBuf = 0;
        let bitCount = 0;
        for (let i = 0; i < data.length; i++) {
            bitBuf = (bitBuf << 8) | data[i];
            bitCount += 8;
            while (bitCount >= bpcVal) {
                bitCount -= bpcVal;
                const val = (bitBuf >>> bitCount) & lowMask;
                bitBuf &= (1 << bitCount) - 1;
                const off = pixelIdx * channels + ch;
                pixels[off] = (pixels[off] & clearMask) | val;
                ch++;
                if (ch === 3) { ch = 0; pixelIdx++; }
            }
        }
        if (bitCount > 0) {
            const val = (bitBuf << (bpcVal - bitCount)) & lowMask;
            const off = pixelIdx * channels + ch;
            pixels[off] = (pixels[off] & clearMask) | val;
        }
    };

    const refW = 32;
    const refH = 32;
    for (const ch of [3, 4]) {
        const base = new Uint8Array(refW * refH * ch);
        for (let i = 0; i < base.length; i++) base[i] = (i * 29 + 17) & 0xff;
        for (const bpcVal of [1, 2, 3, 4]) {
            for (const bodyLen of [0, 1, 2, 3, 4, 7, 8, 9, 10, 15, 16, 17, 32]) {
                const env = new Uint8Array(12 + bodyLen);
                env.set(MAGIC_F2PE, 0);
                env[4] = ENVELOPE_VERSION;
                env[5] = 0;
                writeUint48BE(new DataView(env.buffer), 6, bodyLen);
                for (let k = 0; k < bodyLen; k++) env[12 + k] = (k * 37 + bpcVal) & 0xff;

                const fastOut = embedLsb(base, ch, refW, refH, env, bpcVal);
                const refOut = base.slice();
                const pre = new Uint8Array([0x46, 0x32, 0x50, 0x53, (1 << 4) | bpcVal, 0]);
                pre[5] = crc8(pre.subarray(0, 5));
                refWriteBits(refOut, ch, 0, pre, 1);
                refWriteBits(refOut, ch, STEGO_PREAMBLE_PIXELS, env, bpcVal);

                assert.deepEqual(fastOut, refOut, `Bit mismatch for ch=${ch}, bpc=${bpcVal}, bodyLen=${bodyLen}`);
                const got = extractLsb(fastOut, ch, refW, refH);
                assert.equal(got.bpc, bpcVal);
                assert.deepEqual(got.envelopeBytes, env);
            }
        }
    }
});

test('5. Hide (Container Chunk fpDa) <-> Extract: zero-re-encode, huge payload in tiny PNG, replace existing', async () => {
    const tinyPixels = new Uint8Array(16 * 16 * 4);
    for (let i = 0; i < tinyPixels.length; i++) tinyPixels[i] = i & 0xff;
    const { pngBytes: tinyCarrier } = await encodePng(tinyPixels, 16, 16, { colorType: 6, compression: 'fast' });

    // Inject an ancillary tEXt chunk to verify it is preserved verbatim
    const chunks = parsePngChunks(tinyCarrier);
    const withText = new Uint8Array(Buffer.concat([
        PNG_SIGNATURE,
        tinyCarrier.subarray(chunks[0].offset, chunks[0].offset + 12 + chunks[0].length),
        createPngChunk('tEXt', Buffer.from('Comment\0preserved')),
        tinyCarrier.subarray(chunks[1].offset, chunks[1].offset + 12 + chunks[1].length),
        createPngChunk('IEND', Buffer.alloc(0)),
    ]));

    const hugeSecret = new Uint8Array(crypto.randomBytes(2 * 1024 * 1024));
    const hidden = await hideFileInPng({
        carrierBytes: withText,
        carrierName: 'tiny.png',
        secretBytes: hugeSecret,
        secretName: 'huge.bin',
        method: 'auto', // auto must fall back to chunk
        bpc: 2,
        password: 'chunk-pw',
    });
    assert.equal(hidden.method, 'chunk');

    // Carrier pixels and tEXt chunk remain 100% identical
    const afterPixels = await decodePngPixels(hidden.pngBytes);
    assert.deepEqual(afterPixels.pixels, tinyPixels);
    assert.ok(parsePngChunks(hidden.pngBytes).some((c) => c.type === 'tEXt'));

    const extracted = await extractFromPng(hidden.pngBytes, { password: 'chunk-pw' });
    assert.equal(extracted.mode, 'chunk');
    assert.equal(extracted.fileName, 'huge.bin');
    assert.deepEqual(extracted.bytes, hugeSecret);

    // Replacing existing fpDa chunk with new payload works cleanly
    const replacement = new TextEncoder().encode('new secret');
    const replaced = await hideFileInPng({
        carrierBytes: hidden.pngBytes,
        carrierName: 'tiny.hidden.png',
        secretBytes: replacement,
        secretName: 'new.txt',
        method: 'chunk',
    });
    const ext2 = await extractFromPng(replaced.pngBytes);
    assert.equal(ext2.fileName, 'new.txt');
    assert.deepEqual(ext2.bytes, replacement);
});

test('6. Security & Corruption: path traversal, CRC-32 flip, SHA-256 flip, invalid PNGs', async () => {
    assert.equal(sanitizeFileName('../../evil.exe'), 'evil.exe');
    assert.equal(sanitizeFileName('C:\\Windows\\System32\\cmd.exe'), 'cmd.exe');
    assert.equal(sanitizeFileName('..'), 'decoded.bin');

    const raw = new TextEncoder().encode('Integrity check payload');
    const conv = await convertFileToPng(raw, '../../evil.exe', { compression: 'fast' });
    const extSafe = await extractFromPng(conv.pngBytes);
    assert.equal(extSafe.fileName, 'evil.exe');

    // Bit-flip in IDAT -> CRC-32 mismatch
    const chunks = parsePngChunks(conv.pngBytes);
    const idat = chunks.find((c) => c.type === 'IDAT');
    const badCrc = conv.pngBytes.slice();
    badCrc[idat.offset + 8] ^= 0x01;
    await assert.rejects(() => extractFromPng(badCrc), /CRC-32 mismatch/);

    // Bit-flip in payload with valid recomputed PNG -> SHA-256 mismatch
    const decoded = await decodePngPixels(conv.pngBytes);
    const tamperedPixels = decoded.pixels.slice();
    // Flip last byte of inner payload before padding
    const payloadByteIdx = 12 + 2 + 'evil.exe'.length + 6 + 32 + 5;
    tamperedPixels[payloadByteIdx] ^= 0xff;
    const { pngBytes: validCrcTampered } = await encodePng(tamperedPixels, decoded.width, decoded.height, { compression: 'fast' });
    await assert.rejects(() => extractFromPng(validCrcTampered), /SHA-256 mismatch/);

    // Non-PNG & plain regular PNG
    await assert.rejects(() => extractFromPng(new TextEncoder().encode('not png')), /Not a valid PNG/);
    const plainPng = (await encodePng(new Uint8Array(64 * 64 * 4).fill(0x55), 64, 64, { compression: 'fast' })).pngBytes;
    await assert.rejects(() => extractFromPng(plainPng), /No File2PNG data found/);
});

test('7. Throughput benchmark (4 MiB payload)', async () => {
    const size = 4 * 1024 * 1024;
    const randomBuf = new Uint8Array(crypto.randomBytes(size));
    const repeatBuf = new Uint8Array(Buffer.from('FILE2PNG-BENCH-0123456789ABCDEF-'.repeat(size / 32)));

    const mb = size / (1024 * 1024);

    let t0 = performance.now();
    const storePng = await convertFileToPng(randomBuf, 'bench.bin', { compression: 'fast' });
    const tStore = performance.now() - t0;

    t0 = performance.now();
    await extractFromPng(storePng.pngBytes);
    const tStoreExt = performance.now() - t0;

    t0 = performance.now();
    await convertFileToPng(repeatBuf, 'bench.txt', { compression: 'compact' });
    const tZlib = performance.now() - t0;

    // 1024x1024 carrier (~1.5 MB capacity at 4 bpc) for LSB bench with 1 MiB payload
    const carrierPixels = new Uint8Array(1024 * 1024 * 3);
    const { pngBytes: carrier } = await encodePng(carrierPixels, 1024, 1024, { colorType: 2, compression: 'fast' });
    const stegoPayload = randomBuf.subarray(0, 1024 * 1024);

    t0 = performance.now();
    const stegoOut = await hideFileInPng({
        carrierBytes: carrier,
        carrierName: 'c.png',
        secretBytes: stegoPayload,
        secretName: 's.bin',
        method: 'stego',
        bpc: 4,
        compression: 'fast',
    });
    const tLsbHide = performance.now() - t0;

    t0 = performance.now();
    await extractFromPng(stegoOut.pngBytes);
    const tLsbExt = performance.now() - t0;

    t0 = performance.now();
    const chunkOut = await hideFileInPng({
        carrierBytes: carrier,
        carrierName: 'c.png',
        secretBytes: randomBuf,
        secretName: 'c.bin',
        method: 'chunk',
        compression: 'fast',
    });
    const tChunkHide = performance.now() - t0;

    t0 = performance.now();
    await extractFromPng(chunkOut.pngBytes);
    const tChunkExt = performance.now() - t0;

    console.log(
        `[Bench 4 MiB] Store Convert: ${(mb / (tStore / 1000)).toFixed(1)} MB/s | ` +
        `Store Extract: ${(mb / (tStoreExt / 1000)).toFixed(1)} MB/s | ` +
        `Zlib Convert: ${(mb / (tZlib / 1000)).toFixed(1)} MB/s | ` +
        `LSB 1 MiB Hide/Ext: ${(1 / (tLsbHide / 1000)).toFixed(1)}/${(1 / (tLsbExt / 1000)).toFixed(1)} MB/s | ` +
        `Chunk Hide/Ext: ${(mb / (tChunkHide / 1000)).toFixed(1)}/${(mb / (tChunkExt / 1000)).toFixed(1)} MB/s`
    );
});
