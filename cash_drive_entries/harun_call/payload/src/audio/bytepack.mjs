// SPDX-License-Identifier: GPL-3.0-or-later
// Novel Idea #4: Lossless Alpha=255 RGB PNG Byte-Pack decoder (zero fetch(), `img-src 'self'`)
// with automatic live CRC32 verification and transparent ES Module Base64 fallback.

import { crc32Bytes } from "../core/prng.mjs";

const PACK_MAGIC = [0x48, 0x42, 0x50, 0x31]; // "HBP1"

export function decodeBase64ToBytes(b64) {
  if (typeof b64 !== "string") {
    throw new TypeError("Base64 payload must be a string");
  }
  const normalized = b64.replace(/\s+/g, "");
  if (normalized.length % 4 !== 0 || (normalized.length > 0 && !/^[A-Za-z0-9+/]*={0,2}$/.test(normalized))) {
    throw new Error("Invalid Base64 characters in binary pack");
  }
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(normalized, "base64"));
  }
  const binStr = atob(normalized);
  const out = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) {
    out[i] = binStr.charCodeAt(i);
  }
  return out;
}

const MAX_PNG_PACK_PIXELS = 16_777_216; // 48 MiB RGB hard ceiling

function validateExpectedCrc32(expectedCrc32) {
  if (expectedCrc32 === undefined) return null;
  if (
    typeof expectedCrc32 !== "number" ||
    !Number.isInteger(expectedCrc32) ||
    expectedCrc32 < 0 ||
    expectedCrc32 > 0xffffffff
  ) {
    throw new TypeError(`Invalid expectedCrc32 value: ${String(expectedCrc32)}`);
  }
  return expectedCrc32 >>> 0;
}

/**
 * Loads a lossless Alpha=255 RGB PNG via `<img>` (`img-src 'self'`, zero `fetch()`),
 * extracts exact packed bytes, and validates header magic + CRC32.
 * Falls back cleanly to `fallbackBase64` if running headless or if device color
 * management alters any pixel byte.
 */
export async function loadVerifiedBinaryPack({ pngUrl, fallbackBase64, expectedCrc32 }) {
  const expected = validateExpectedCrc32(expectedCrc32);
  if (pngUrl && typeof Image !== "undefined" && typeof document !== "undefined") {
    try {
      const bytes = await decodePngBytePackUrl(pngUrl);
      const actualCrc = crc32Bytes(bytes);
      if (expected === null || actualCrc === expected) {
        return { bytes, transport: "png-rgb-lossless", crcVerified: true };
      }
    } catch {
      // Transparent fallback to ES Module Base64 chunk
    }
  }
  const bytes = decodeBase64ToBytes(fallbackBase64);
  const actualCrc = crc32Bytes(bytes);
  if (expected !== null && actualCrc !== expected) {
    throw new Error(`Binary pack CRC32 mismatch: ${actualCrc} != ${expected}`);
  }
  return { bytes, transport: "esm-base64", crcVerified: expected !== null };
}

function decodePngBytePackUrl(url) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.decoding = "async";
    img.onload = async () => {
      let canvas = null;
      try {
        if (typeof img.decode === "function") {
          await img.decode();
        }
        if (!(img.naturalWidth > 0) || !(img.naturalHeight > 0)) {
          throw new Error("Empty PNG pack dimensions");
        }
        if (img.naturalWidth * img.naturalHeight > MAX_PNG_PACK_PIXELS) {
          throw new Error("PNG pack dimensions exceed safe memory cap");
        }
        canvas = document.createElement("canvas");
        canvas.width = img.naturalWidth;
        canvas.height = img.naturalHeight;
        const ctx = canvas.getContext("2d", {
          willReadFrequently: true,
          colorSpace: "srgb",
        });
        if (!ctx) throw new Error("2D context unavailable");
        ctx.drawImage(img, 0, 0);
        const rgba = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
        const rgb = new Uint8Array((rgba.length / 4) * 3);
        if (rgb.length < 12) throw new Error("Truncated HBP1 header");
        let j = 0;
        for (let i = 0; i < rgba.length; i += 4) {
          rgb[j++] = rgba[i];
          rgb[j++] = rgba[i + 1];
          rgb[j++] = rgba[i + 2];
        }
        for (let m = 0; m < 4; m++) {
          if (rgb[m] !== PACK_MAGIC[m]) throw new Error("Invalid HBP1 magic");
        }
        const view = new DataView(rgb.buffer, rgb.byteOffset, rgb.byteLength);
        const byteLen = view.getUint32(4, true);
        const hdrCrc = view.getUint32(8, true);
        if (12 + byteLen > rgb.length) throw new Error("Truncated HBP1 payload");
        const payload = rgb.slice(12, 12 + byteLen);
        if (crc32Bytes(payload) !== hdrCrc) throw new Error("HBP1 header CRC mismatch");
        resolve(payload);
      } catch (err) {
        reject(err);
      } finally {
        if (canvas) {
          canvas.width = 0;
          canvas.height = 0;
        }
      }
    };
    img.onerror = () => reject(new Error(`Failed to load PNG pack: ${url}`));
    img.onabort = () => reject(new Error(`Aborted loading PNG pack: ${url}`));
    img.src = url;
  });
}
