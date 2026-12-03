// SPDX-License-Identifier: GPL-3.0-or-later
// Zero-allocation column-major Mat4 math & orthographic pixel-snapped camera helpers.

export function mat4Create() {
  const m = new Float32Array(16);
  m[0] = 1;
  m[5] = 1;
  m[10] = 1;
  m[15] = 1;
  return m;
}

export function mat4Identity(out) {
  out.fill(0);
  out[0] = 1;
  out[5] = 1;
  out[10] = 1;
  out[15] = 1;
  return out;
}

function finiteOr(v, fallback = 0) {
  return typeof v === "number" && Number.isFinite(v) ? v : fallback;
}

export function mat4Ortho(out, left, right, bottom, top, near, far) {
  const l = finiteOr(left, -1);
  const r = finiteOr(right, 1);
  const b = finiteOr(bottom, -1);
  const t = finiteOr(top, 1);
  const n = finiteOr(near, -1);
  const f = finiteOr(far, 1);
  const dx = l - r;
  const dy = b - t;
  const dz = n - f;
  const lr = Math.abs(dx) > 1e-6 ? 1 / dx : -0.5;
  const bt = Math.abs(dy) > 1e-6 ? 1 / dy : -0.5;
  const nf = Math.abs(dz) > 1e-6 ? 1 / dz : -0.5;
  out.fill(0);
  out[0] = -2 * lr;
  out[5] = -2 * bt;
  out[10] = 2 * nf;
  out[12] = (l + r) * lr;
  out[13] = (t + b) * bt;
  out[14] = (f + n) * nf;
  out[15] = 1;
  return out;
}

export function mat4LookAt(out, eye, center, up) {
  const ex = finiteOr(eye?.[0], 0);
  const ey = finiteOr(eye?.[1], 0);
  const ez = finiteOr(eye?.[2], 1);
  const cx = finiteOr(center?.[0], 0);
  const cy = finiteOr(center?.[1], 0);
  const cz = finiteOr(center?.[2], 0);
  let zx = ex - cx;
  let zy = ey - cy;
  let zz = ez - cz;
  let len = Math.hypot(zx, zy, zz);
  if (!Number.isFinite(len) || len < 1e-6) {
    zx = 0;
    zy = 0;
    zz = 1;
  } else {
    zx /= len;
    zy /= len;
    zz /= len;
  }

  let ux = finiteOr(up?.[0], 0);
  let uy = finiteOr(up?.[1], 1);
  let uz = finiteOr(up?.[2], 0);
  let xx = uy * zz - uz * zy;
  let xy = uz * zx - ux * zz;
  let xz = ux * zy - uy * zx;
  len = Math.hypot(xx, xy, xz);
  if (!Number.isFinite(len) || len < 1e-5) {
    // Fallback up axis when view ray is collinear with requested up vector
    ux = 0;
    uy = Math.abs(zy) > 0.9 ? 0 : 1;
    uz = Math.abs(zy) > 0.9 ? 1 : 0;
    xx = uy * zz - uz * zy;
    xy = uz * zx - ux * zz;
    xz = ux * zy - uy * zx;
    len = Math.hypot(xx, xy, xz) || 1;
  }
  xx /= len;
  xy /= len;
  xz /= len;

  const yx = zy * xz - zz * xy;
  const yy = zz * xx - zx * xz;
  const yz = zx * xy - zy * xx;

  out[0] = xx;
  out[1] = yx;
  out[2] = zx;
  out[3] = 0;
  out[4] = xy;
  out[5] = yy;
  out[6] = zy;
  out[7] = 0;
  out[8] = xz;
  out[9] = yz;
  out[10] = zz;
  out[11] = 0;
  out[12] = -(xx * ex + xy * ey + xz * ez);
  out[13] = -(yx * ex + yy * ey + yz * ez);
  out[14] = -(zx * ex + zy * ey + zz * ez);
  out[15] = 1;
  return out;
}

export function mat4Mul(out, a, b) {
  const a00 = a[0], a01 = a[1], a02 = a[2], a03 = a[3];
  const a10 = a[4], a11 = a[5], a12 = a[6], a13 = a[7];
  const a20 = a[8], a21 = a[9], a22 = a[10], a23 = a[11];
  const a30 = a[12], a31 = a[13], a32 = a[14], a33 = a[15];

  for (let i = 0; i < 4; i++) {
    const b0 = b[i * 4];
    const b1 = b[i * 4 + 1];
    const b2 = b[i * 4 + 2];
    const b3 = b[i * 4 + 3];
    out[i * 4] = b0 * a00 + b1 * a10 + b2 * a20 + b3 * a30;
    out[i * 4 + 1] = b0 * a01 + b1 * a11 + b2 * a21 + b3 * a31;
    out[i * 4 + 2] = b0 * a02 + b1 * a12 + b2 * a22 + b3 * a32;
    out[i * 4 + 3] = b0 * a03 + b1 * a13 + b2 * a23 + b3 * a33;
  }
  return out;
}

/** Builds a TRS matrix (Translate * RotY * RotZ * RotX * Scale) around a pivot point. */
export function mat4PartTransform(out, tx, ty, tz, rx, ry, rz, sx, sy, sz, px = 0, py = 0, pz = 0) {
  const ftx = finiteOr(tx, 0), fty = finiteOr(ty, 0), ftz = finiteOr(tz, 0);
  const frx = finiteOr(rx, 0), fry = finiteOr(ry, 0), frz = finiteOr(rz, 0);
  const fsx = finiteOr(sx, 1), fsy = finiteOr(sy, 1), fsz = finiteOr(sz, 1);
  const fpx = finiteOr(px, 0), fpy = finiteOr(py, 0), fpz = finiteOr(pz, 0);
  const cx = Math.cos(frx), sxr = Math.sin(frx);
  const cy = Math.cos(fry), syr = Math.sin(fry);
  const cz = Math.cos(frz), szr = Math.sin(frz);

  // Exact orthonormal R = Ry * Rz * Rx (det = +1, identity at rx=ry=rz=0)
  const r00 = cy * cz;
  const r01 = -cy * szr * cx + syr * sxr;
  const r02 = cy * szr * sxr + syr * cx;
  const r10 = szr;
  const r11 = cz * cx;
  const r12 = -cz * sxr;
  const r20 = -syr * cz;
  const r21 = syr * szr * cx + cy * sxr;
  const r22 = -syr * szr * sxr + cy * cx;

  out[0] = r00 * fsx;
  out[1] = r10 * fsx;
  out[2] = r20 * fsx;
  out[3] = 0;
  out[4] = r01 * fsy;
  out[5] = r11 * fsy;
  out[6] = r21 * fsy;
  out[7] = 0;
  out[8] = r02 * fsz;
  out[9] = r12 * fsz;
  out[10] = r22 * fsz;
  out[11] = 0;

  // Apply pivot compensation so parts rotate cleanly around neck / crown / waist sockets
  const ox = -(out[0] * fpx + out[4] * fpy + out[8] * fpz) + fpx + ftx;
  const oy = -(out[1] * fpx + out[5] * fpy + out[9] * fpz) + fpy + fty;
  const oz = -(out[2] * fpx + out[6] * fpy + out[10] * fpz) + fpz + ftz;
  out[12] = ox;
  out[13] = oy;
  out[14] = oz;
  out[15] = 1;
  return out;
}

/**
 * Computes exact integer device-pixel virtual scaling for crisp 2D voxel art (Q19:A).
 * - POCO F7 (1280 x 2772): scale=3 -> 426 x 924 (or tier-2 scale=4 -> 320 x 693 exact!)
 * - 1080 x 2400 phone    : scale=3 -> 360 x 800 exact!
 */
export function computeIntegerVirtualViewport(devW, devH, targetBaseWidth = 360) {
  const safeW = Math.max(240, Number.isFinite(devW) ? devW | 0 : 1080);
  const safeH = Math.max(320, Number.isFinite(devH) ? devH | 0 : 2400);
  const safeBase = Number.isFinite(targetBaseWidth) && targetBaseWidth > 0
    ? Math.max(120, Math.min(2048, targetBaseWidth))
    : 360;
  const scale = Math.max(1, Math.floor(safeW / safeBase));
  const virtW = Math.max(180, Math.floor(safeW / scale));
  const virtH = Math.max(240, Math.floor(safeH / scale));
  const drawW = virtW * scale;
  const drawH = virtH * scale;
  const offsetX = Math.floor((safeW - drawW) / 2);
  const offsetY = Math.floor((safeH - drawH) / 2);
  return { scale, virtW, virtH, drawW, drawH, offsetX, offsetY };
}
