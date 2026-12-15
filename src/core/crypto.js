import { Sha256 } from './checksums.js';

const PBKDF2_ITERATIONS = 600_000;
export const HASH_CHUNK_SIZE = 4 * 1024 * 1024;
const SALT_LEN = 16;
const IV_LEN = 12;
const GCM_TAG_LEN = 16;
const TEXT_ENCODER = new TextEncoder();

export class PasswordError extends Error {
    constructor(message, code) {
        super(message);
        this.name = 'PasswordError';
        this.code = code;
    }
}

function getSubtle() {
    return globalThis.crypto?.subtle || null;
}

export async function sha256(bytes) {
    const subtle = getSubtle();
    if (subtle) {
        const digest = await subtle.digest('SHA-256', bytes);
        return new Uint8Array(digest);
    }
    return new Sha256().update(bytes).digest();
}

export class ChunkedSha256 {
    constructor(chunkSize = HASH_CHUNK_SIZE) {
        this._chunkSize = chunkSize;
        this._buf = null;
        this._bufPos = 0;
        this._pending = [];
        this._inFlight = [];
    }

    async _pushChunkHash(slice, asyncOk) {
        if (!asyncOk) {
            this._pending.push(await sha256(slice));
            return;
        }
        while (this._inFlight.length >= 2) {
            await this._inFlight.shift();
        }
        const p = sha256(slice);
        this._inFlight.push(p);
        this._pending.push(p);
    }

    async update(bytes, owned = false) {
        if (!bytes || bytes.length === 0) return;
        let off = 0;
        const len = bytes.length;
        const cs = this._chunkSize;

        while (this._bufPos === 0 && len - off >= cs) {
            await this._pushChunkHash(bytes.subarray(off, off + cs), owned);
            off += cs;
        }

        while (off < len) {
            if (!this._buf) {
                this._buf = new Uint8Array(cs);
            }
            const take = Math.min(cs - this._bufPos, len - off);
            this._buf.set(bytes.subarray(off, off + take), this._bufPos);
            this._bufPos += take;
            off += take;

            if (this._bufPos === cs) {
                const full = this._buf;
                this._buf = null;
                this._bufPos = 0;
                await this._pushChunkHash(full, true);
            }
        }
    }

    async digest() {
        const digests = await Promise.all(this._pending);
        this._inFlight.length = 0;

        if (digests.length === 0) {
            return await sha256(this._buf ? this._buf.subarray(0, this._bufPos) : new Uint8Array(0));
        }
        if (digests.length === 1 && this._bufPos === 0) {
            return digests[0];
        }
        if (this._bufPos > 0) {
            digests.push(await sha256(this._buf.subarray(0, this._bufPos)));
            this._bufPos = 0;
        }
        const concat = new Uint8Array(digests.length * 32);
        for (let i = 0; i < digests.length; i++) {
            concat.set(digests[i], i * 32);
        }
        return await sha256(concat);
    }
}

export async function deriveAesKey(password, salt, usage) {
    const subtle = getSubtle();
    if (!subtle) {
        throw new Error('AES-256-GCM requires Web Crypto (use HTTPS or localhost).');
    }
    const baseKey = await subtle.importKey(
        'raw',
        TEXT_ENCODER.encode(password),
        'PBKDF2',
        false,
        ['deriveKey']
    );
    return subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt,
            iterations: PBKDF2_ITERATIONS,
            hash: 'SHA-256',
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        [usage]
    );
}

export function makeChunkIv(baseNonce, chunkIndex) {
    const iv = new Uint8Array(baseNonce);
    const view = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
    const tail = view.getUint32(8, false);
    view.setUint32(8, (tail ^ (chunkIndex >>> 0)) >>> 0, false);
    return iv;
}

export function makeChunkAad(header12, chunkIndex, isFinal) {
    const aad = new Uint8Array(17);
    aad.set(header12, 0);
    const view = new DataView(aad.buffer);
    view.setUint32(12, chunkIndex >>> 0, false);
    aad[16] = isFinal ? 1 : 0;
    return aad;
}

export async function encryptChunk(key, baseNonce, chunkIndex, isFinal, header12, plaintext) {
    const subtle = getSubtle();
    if (!subtle) {
        throw new Error('Encryption requires Web Crypto API (HTTPS or localhost).');
    }
    const iv = makeChunkIv(baseNonce, chunkIndex);
    const aad = makeChunkAad(header12, chunkIndex, isFinal);
    return new Uint8Array(
        await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plaintext)
    );
}

export async function decryptChunk(key, baseNonce, chunkIndex, isFinal, header12, ciphertext) {
    const subtle = getSubtle();
    if (!subtle) {
        throw new Error('Decryption requires Web Crypto API (HTTPS or localhost).');
    }
    const iv = makeChunkIv(baseNonce, chunkIndex);
    const aad = makeChunkAad(header12, chunkIndex, isFinal);
    try {
        return new Uint8Array(
            await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, ciphertext)
        );
    } catch {
        throw new PasswordError('Incorrect password or corrupted encrypted data.', 'WRONG_PASSWORD');
    }
}

export async function encryptBytes(plaintext, password, aad) {
    const subtle = getSubtle();
    if (!subtle || !globalThis.crypto?.getRandomValues) {
        throw new Error('Encryption requires Web Crypto API (HTTPS or localhost).');
    }

    const salt = new Uint8Array(SALT_LEN);
    const iv = new Uint8Array(IV_LEN);
    globalThis.crypto.getRandomValues(salt);
    globalThis.crypto.getRandomValues(iv);

    const key = await deriveAesKey(password, salt, 'encrypt');
    const encrypted = new Uint8Array(
        await subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: aad },
            key,
            plaintext
        )
    );

    const out = new Uint8Array(SALT_LEN + IV_LEN + encrypted.length);
    out.set(salt, 0);
    out.set(iv, SALT_LEN);
    out.set(encrypted, SALT_LEN + IV_LEN);
    return out;
}

export async function decryptBytes(encryptedBody, password, aad) {
    if (!password) {
        throw new PasswordError('Password required to decrypt this file.', 'PASSWORD_REQUIRED');
    }
    if (encryptedBody.length < SALT_LEN + IV_LEN + GCM_TAG_LEN) {
        throw new Error('Encrypted payload is truncated or malformed.');
    }

    const subtle = getSubtle();
    if (!subtle) {
        throw new Error('Decryption requires Web Crypto API (HTTPS or localhost).');
    }

    const salt = encryptedBody.subarray(0, SALT_LEN);
    const iv = encryptedBody.subarray(SALT_LEN, SALT_LEN + IV_LEN);
    const ciphertext = encryptedBody.subarray(SALT_LEN + IV_LEN);

    const key = await deriveAesKey(password, salt, 'decrypt');
    try {
        const plain = await subtle.decrypt(
            { name: 'AES-GCM', iv, additionalData: aad },
            key,
            ciphertext
        );
        return new Uint8Array(plain);
    } catch {
        throw new PasswordError('Incorrect password or corrupted encrypted data.', 'WRONG_PASSWORD');
    }
}
