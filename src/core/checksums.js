const CRC_TABLES = new Uint32Array(2048);
for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    CRC_TABLES[n] = c >>> 0;
}
for (let t = 1; t < 8; t++) {
    const prevBase = (t - 1) * 256;
    const currBase = t * 256;
    for (let n = 0; n < 256; n++) {
        const c = CRC_TABLES[prevBase + n];
        CRC_TABLES[currBase + n] = ((c >>> 8) ^ CRC_TABLES[c & 0xff]) >>> 0;
    }
}

export function crc32Update(buf, crc = 0xffffffff) {
    let c = crc >>> 0;
    const len = buf.length;
    let i = 0;

    while (i + 8 <= len) {
        const c0 = (c ^ (buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16) | (buf[i + 3] << 24))) >>> 0;
        const c1 = (buf[i + 4] | (buf[i + 5] << 8) | (buf[i + 6] << 16) | (buf[i + 7] << 24)) >>> 0;
        c = (
            CRC_TABLES[1792 + (c0 & 0xff)] ^
            CRC_TABLES[1536 + ((c0 >>> 8) & 0xff)] ^
            CRC_TABLES[1280 + ((c0 >>> 16) & 0xff)] ^
            CRC_TABLES[1024 + (c0 >>> 24)] ^
            CRC_TABLES[768 + (c1 & 0xff)] ^
            CRC_TABLES[512 + ((c1 >>> 8) & 0xff)] ^
            CRC_TABLES[256 + ((c1 >>> 16) & 0xff)] ^
            CRC_TABLES[c1 >>> 24]
        ) >>> 0;
        i += 8;
    }

    while (i < len) {
        c = (CRC_TABLES[(c ^ buf[i]) & 0xff] ^ (c >>> 8)) >>> 0;
        i++;
    }
    return c;
}

export function crc32Finalize(crc) {
    return (crc ^ 0xffffffff) >>> 0;
}

export function adler32Update(buf, adler = 1) {
    const MOD = 65521;
    const NMAX = 5552;
    let s1 = adler & 0xffff;
    let s2 = (adler >>> 16) & 0xffff;
    let i = 0;
    const len = buf.length;

    while (i < len) {
        const end = Math.min(len, i + NMAX);
        while (i + 4 <= end) {
            s1 += buf[i]; s2 += s1;
            s1 += buf[i + 1]; s2 += s1;
            s1 += buf[i + 2]; s2 += s1;
            s1 += buf[i + 3]; s2 += s1;
            i += 4;
        }
        while (i < end) {
            s1 += buf[i++];
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    return ((s2 << 16) | s1) >>> 0;
}

export function crc8(bytes) {
    let crc = 0;
    for (let i = 0; i < bytes.length; i++) {
        crc ^= bytes[i];
        for (let b = 0; b < 8; b++) {
            crc = (crc & 0x80) ? (((crc << 1) ^ 0x07) & 0xff) : ((crc << 1) & 0xff);
        }
    }
    return crc;
}

const SHA_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA_INIT = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
}

function shaCompress(state, block, offset, w) {
    for (let i = 0; i < 16; i++) {
        const j = offset + i * 4;
        w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = state[0], b = state[1], c = state[2], d = state[3];
    let e = state[4], f = state[5], g = state[6], h = state[7];

    for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }

    state[0] = (state[0] + a) >>> 0;
    state[1] = (state[1] + b) >>> 0;
    state[2] = (state[2] + c) >>> 0;
    state[3] = (state[3] + d) >>> 0;
    state[4] = (state[4] + e) >>> 0;
    state[5] = (state[5] + f) >>> 0;
    state[6] = (state[6] + g) >>> 0;
    state[7] = (state[7] + h) >>> 0;
}

export class Sha256 {
    constructor() {
        this._state = new Uint32Array(SHA_INIT);
        this._block = new Uint8Array(64);
        this._blockLen = 0;
        this._totalBytes = 0n;
        this._w = new Uint32Array(64);
    }

    update(input) {
        const data = input instanceof Uint8Array ? input : new Uint8Array(input);
        const len = data.length;
        if (len === 0) return this;

        this._totalBytes += BigInt(len);
        let pos = 0;

        if (this._blockLen > 0) {
            const needed = 64 - this._blockLen;
            if (len < needed) {
                this._block.set(data, this._blockLen);
                this._blockLen += len;
                return this;
            }
            this._block.set(data.subarray(0, needed), this._blockLen);
            shaCompress(this._state, this._block, 0, this._w);
            this._blockLen = 0;
            pos = needed;
        }

        while (pos + 64 <= len) {
            shaCompress(this._state, data, pos, this._w);
            pos += 64;
        }

        if (pos < len) {
            this._block.set(data.subarray(pos), 0);
            this._blockLen = len - pos;
        }
        return this;
    }

    digest() {
        const state = new Uint32Array(this._state);
        const block = new Uint8Array(64);
        block.set(this._block.subarray(0, this._blockLen));
        const w = new Uint32Array(64);

        let len = this._blockLen;
        block[len++] = 0x80;

        if (len > 56) {
            block.fill(0, len, 64);
            shaCompress(state, block, 0, w);
            block.fill(0, 0, 56);
        } else {
            block.fill(0, len, 56);
        }

        const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
        view.setBigUint64(56, this._totalBytes * 8n, false);
        shaCompress(state, block, 0, w);

        const out = new Uint8Array(32);
        const outView = new DataView(out.buffer, out.byteOffset, out.byteLength);
        for (let i = 0; i < 8; i++) {
            outView.setUint32(i * 4, state[i], false);
        }
        return out;
    }
}

export function hexFromBytes(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
        out += bytes[i].toString(16).padStart(2, '0');
    }
    return out;
}

export function bytesEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
}
