# file2png

Zero-dependency browser app that encodes any file into a lossless PNG, hides files inside PNGs via LSB steganography or private `fpDa` chunks, and extracts them back locally. Live at [https://file2png.vercel.app](https://file2png.vercel.app).

## Why file2png

- **Manual PNG engine, zero `<canvas>` corruption:** Parses and writes `IHDR`, `IDAT`, `IEND`, and `fpDa` chunks directly in JS (`src/core/png.js`, `src/core/stream.js`), avoiding HTML5 `<canvas>` alpha-premultiplication loss.
- **Zero dependencies, zero build step:** Runs on vanilla ES modules, Web Workers, Web Crypto (`PBKDF2` + `AES-256-GCM`), and native `CompressionStream` / `DecompressionStream`.
- **Streams files over 2 GB:** Uses `F2PE` v2 4 MiB chunked streaming (`File.slice`, chunked Web Crypto SHA-256, chunked AES-256-GCM) and writes outputs >= 256 MiB directly to disk via the File System Access API (Chrome/Edge).
- **What it does not do:** Does not survive image hosts or messengers that recompress PNGs or convert them to JPEG. LSB steganography and non-PNG carriers require <= 1 GB secret files (use a PNG carrier in `Chunk` mode for larger payloads).

## Quick start

Open [https://file2png.vercel.app](https://file2png.vercel.app), or serve the repo locally over HTTP (required for ES module Workers; Web Crypto requires HTTPS or `localhost`):

```bash
npx serve .
```

Run the test suite (Node.js 20+):

```bash
node --test tests/engine.test.mjs tests/stream.test.mjs
```

## Modes

- **Convert:** Encodes any file into an 8-bit RGBA PNG. `Auto` samples the first 32 KiB and picks Stored DEFLATE (`BTYPE=00`) for incompressible data or `CompressionStream('deflate')` when compression ratio < 0.92.
- **Hide:** Embeds a file into a carrier image using RGB LSB steganography (`1–4 bpc`, alpha untouched) or a private `fpDa` PNG chunk (zero pixel re-encoding). `Auto` picks the lowest fitting `bpc` (1–4) before falling back to `fpDa`.
- **Extract:** Probes dropped PNG headers upfront to flag password-locked files before extraction, auto-detects `fpDa` chunks, converted PNGs (`F2PE` v1/v2), and LSB stego (`F2PS`), decrypts AES-256-GCM payloads, and verifies integrity hashes.

## Binary format (`F2PE`)

| Offset | Field | Size | Notes |
| --- | --- | --- | --- |
| `0` | Magic | 4 B | `F2PE` |
| `4` | Version | 1 B | `0x01` (in-memory) or `0x02` (streaming) |
| `5` | Flags | 1 B | `0x01` = AES-256-GCM, `0x02` = inner zlib, `0x04` = 4 MiB chunked SHA-256 |
| `6` | Body length | 6 B | `uint48 BE` |
| `12` | Body | `bodyLen` B | Payload + metadata + 32 B integrity hash |

- **v1 (`0x01`):** `[nameLen:u16 BE][name:UTF-8][origSize:u48 BE][sha256:32 B][payload]` (encrypted as `salt(16) + iv(12) + AES-256-GCM(inner)`).
- **v2 (`0x02`):** Streaming layout with 4 MiB AES-256-GCM chunks (`chunkSize = 4 MiB`) and trailing 32 B digest (`aad = header[0..12] || chunkIndex:u32 || isFinal:u8`).

## Status & License

Actively maintained (`main` branch). No `LICENSE` file is currently included in the repository.
