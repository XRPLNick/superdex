'use strict';

/**
 * Zero-Dependency Pure-JS ISO/IEC 18004 QR Code SVG Generator (Versions 1..12, Byte Mode, EC Level L)
 *
 * Designed for non-custodial client-side rendering inside SuperDex Web Terminal so
 * Monero 8... stealth subaddresses, Xahau/XRPL memos, and swap amounts NEVER touch
 * any external QR image API.
 *
 * Capacity: up to 367 UTF-8 bytes (covers all 12-chain payment URIs & SDEX1 memos).
 */

// [version]: [ecCodewordsPerBlock, g1Blocks, g1DataCodewords, g2Blocks, g2DataCodewords, alignmentCoords]
const VERSION_L_SPECS = {
  1:  [7,  1, 19,  0, 0,  []],
  2:  [10, 1, 34,  0, 0,  [6, 18]],
  3:  [15, 1, 55,  0, 0,  [6, 22]],
  4:  [20, 1, 80,  0, 0,  [6, 26]],
  5:  [26, 1, 108, 0, 0,  [6, 30]],
  6:  [18, 2, 68,  0, 0,  [6, 34]],
  7:  [20, 2, 78,  0, 0,  [6, 22, 38]],
  8:  [24, 2, 97,  0, 0,  [6, 24, 42]],
  9:  [30, 2, 116, 0, 0,  [6, 26, 46]],
  10: [18, 2, 68,  2, 69, [6, 28, 50]],
  11: [20, 4, 81,  0, 0,  [6, 30, 54]],
  12: [24, 2, 92,  2, 93, [6, 32, 58]],
};

// Precompute GF(256) exp & log tables (primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 = 0x11d)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEc(dataBytes, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < dataBytes.length; i++) {
    const factor = dataBytes[i] ^ rem[0];
    for (let j = 0; j < ecCount - 1; j++) {
      rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
    }
    rem[ecCount - 1] = gfMul(gen[ecCount], factor);
  }
  return rem;
}

function utf8ToBytes(str) {
  const s = String(str ?? '');
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(s);
  }
  const out = [];
  for (let i = 0; i < s.length; i++) {
    let cp = s.charCodeAt(i);
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.length) {
      const low = s.charCodeAt(++i);
      cp = 0x10000 + (((cp & 0x3ff) << 10) | (low & 0x3ff));
      out.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f)
      );
    } else {
      out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    }
  }
  return new Uint8Array(out);
}

function selectVersionForByteLen(byteLen) {
  for (let v = 1; v <= 12; v++) {
    const [, g1b, g1d, g2b, g2d] = VERSION_L_SPECS[v];
    const totalDataCodewords = g1b * g1d + g2b * g2d;
    const countBits = v >= 10 ? 16 : 8;
    const maxBytes = Math.floor((totalDataCodewords * 8 - 4 - countBits) / 8);
    if (byteLen <= maxBytes) return v;
  }
  throw new Error(`QR payload too large (${byteLen} bytes > 367 byte limit)`);
}

function buildCodewords(bytes, version) {
  const [ecPerBlock, g1b, g1d, g2b, g2d] = VERSION_L_SPECS[version];
  const totalDataCodewords = g1b * g1d + g2b * g2d;
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };

  // Mode indicator: Byte (0100)
  pushBits(0b0100, 4);
  // Character count indicator
  pushBits(bytes.length, version >= 10 ? 16 : 8);
  for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);

  // Terminator (up to 4 zero bits)
  const capBits = totalDataCodewords * 8;
  const term = Math.min(4, capBits - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0);

  const data = new Uint8Array(totalDataCodewords);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    data[byteIdx++] = b;
  }
  const padBytes = [0xec, 0x11];
  let padToggle = 0;
  while (byteIdx < totalDataCodewords) {
    data[byteIdx++] = padBytes[padToggle];
    padToggle ^= 1;
  }

  // Split into RS blocks & compute EC codewords
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (let b = 0; b < g1b; b++) {
    const blk = data.subarray(offset, offset + g1d);
    offset += g1d;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEc(blk, ecPerBlock));
  }
  for (let b = 0; b < g2b; b++) {
    const blk = data.subarray(offset, offset + g2d);
    offset += g2d;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEc(blk, ecPerBlock));
  }

  // Interleave data codewords, then EC codewords
  const maxDataLen = Math.max(g1d, g2d);
  const out = [];
  for (let i = 0; i < maxDataLen; i++) {
    for (let b = 0; b < dataBlocks.length; b++) {
      if (i < dataBlocks[b].length) out.push(dataBlocks[b][i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (let b = 0; b < ecBlocks.length; b++) {
      out.push(ecBlocks[b][i]);
    }
  }
  return new Uint8Array(out);
}

function computeFormatBits(mask) {
  // EC Level L = 0b01
  const data = (0b01 << 3) | (mask & 7);
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version) {
  let rem = version << 12;
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) rem ^= 0x1f25 << (i - 12);
  }
  return (version << 12) | rem;
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function buildFunctionPatterns(version) {
  const dim = version * 4 + 17;
  const modules = Array.from({ length: dim }, () => new Uint8Array(dim));
  const isFunc = Array.from({ length: dim }, () => new Uint8Array(dim));

  const setFunc = (r, c, dark) => {
    if (r < 0 || c < 0 || r >= dim || c >= dim) return;
    modules[r][c] = dark ? 1 : 0;
    isFunc[r][c] = 1;
  };

  // Finder patterns + 1-module white separators
  const drawFinder = (topR, topC) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = topR + dr;
        const c = topC + dc;
        if (r < 0 || c < 0 || r >= dim || c >= dim) continue;
        const inBorder = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark =
          inBorder &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFunc(r, c, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, dim - 7);
  drawFinder(dim - 7, 0);

  // Timing patterns
  for (let i = 8; i < dim - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const centers = VERSION_L_SPECS[version][5];
  for (let i = 0; i < centers.length; i++) {
    for (let j = 0; j < centers.length; j++) {
      const cr = centers[i];
      const cc = centers[j];
      // Skip corners overlapping the 3 finder patterns
      if ((i === 0 && j === 0) || (i === 0 && j === centers.length - 1) || (i === centers.length - 1 && j === 0)) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFunc(cr + dr, cc + dc, dark);
        }
      }
    }
  }

  // Reserve format info modules & dark module
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = dim - 8; i < dim; i++) {
    setFunc(8, i, false);
    setFunc(i, 8, false);
  }
  setFunc(dim - 8, 8, true);

  // Version info blocks (v >= 7)
  if (version >= 7) {
    const vBits = computeVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = Boolean((vBits >>> i) & 1);
      const r = Math.floor(i / 3);
      const c = dim - 11 + (i % 3);
      setFunc(r, c, dark);
      setFunc(c, r, dark);
    }
  }

  return { dim, modules, isFunc };
}

function writeFormatInfo(modules, dim, mask) {
  const fmt = computeFormatBits(mask);
  // Copy 1 (around top-left finder)
  const copy1Coords = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  for (let i = 0; i < 15; i++) {
    const bit = (fmt >>> (14 - i)) & 1;
    const [r, c] = copy1Coords[i];
    modules[r][c] = bit;
  }
  // Copy 2 (bottom-left vertical + top-right horizontal)
  for (let i = 0; i < 7; i++) {
    modules[dim - 1 - i][8] = (fmt >>> (14 - i)) & 1;
  }
  for (let i = 0; i < 8; i++) {
    modules[8][dim - 8 + i] = (fmt >>> (7 - i)) & 1;
  }
}

function placeDataBits(modules, isFunc, dim, codewords) {
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let right = dim - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // skip vertical timing column
    for (let step = 0; step < dim; step++) {
      const r = upward ? dim - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (isFunc[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx += 1;
        }
        modules[r][c] = bit;
      }
    }
    upward = !upward;
  }
}

function evaluatePenalty(modules, dim) {
  let score = 0;
  // Rule 1: 5+ consecutive same-colored modules in row/col
  for (let r = 0; r < dim; r++) {
    let runColor = modules[r][0];
    let runLen = 1;
    for (let c = 1; c < dim; c++) {
      if (modules[r][c] === runColor) {
        runLen += 1;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runColor = modules[r][c];
        runLen = 1;
      }
    }
  }
  for (let c = 0; c < dim; c++) {
    let runColor = modules[0][c];
    let runLen = 1;
    for (let r = 1; r < dim; r++) {
      if (modules[r][c] === runColor) {
        runLen += 1;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runColor = modules[r][c];
        runLen = 1;
      }
    }
  }
  // Rule 2: 2x2 same-colored blocks
  for (let r = 0; r < dim - 1; r++) {
    for (let c = 0; c < dim - 1; c++) {
      const v = modules[r][c];
      if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
        score += 3;
      }
    }
  }
  // Rule 4: dark/light balance
  let darkCount = 0;
  for (let r = 0; r < dim; r++) {
    for (let c = 0; c < dim; c++) darkCount += modules[r][c];
  }
  const pctDiff = Math.abs((darkCount * 100) / (dim * dim) - 50);
  score += Math.floor(pctDiff / 5) * 10;
  return score;
}

function encodeQrMatrix(text) {
  const bytes = utf8ToBytes(text);
  const version = selectVersionForByteLen(bytes.length);
  const codewords = buildCodewords(bytes, version);
  const { dim, modules: base, isFunc } = buildFunctionPatterns(version);
  placeDataBits(base, isFunc, dim, codewords);

  let bestMask = 0;
  let bestScore = Infinity;
  let bestModules = null;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = base.map((row) => new Uint8Array(row));
    for (let r = 0; r < dim; r++) {
      for (let c = 0; c < dim; c++) {
        if (!isFunc[r][c] && maskBit(mask, r, c)) {
          candidate[r][c] ^= 1;
        }
      }
    }
    writeFormatInfo(candidate, dim, mask);
    const pen = evaluatePenalty(candidate, dim);
    if (pen < bestScore) {
      bestScore = pen;
      bestMask = mask;
      bestModules = candidate;
    }
  }

  return {
    version,
    mask: bestMask,
    size: dim,
    byteLength: bytes.length,
    modules: bestModules,
  };
}

function renderQrSvg(text, { size = 160, margin = 2, fg = '#0B0F0E', bg = '#FFFFFF', label = 'Payment QR Code' } = {}) {
  const qr = encodeQrMatrix(text);
  const sNum = Number(size);
  const safeSize = Number.isFinite(sNum) ? Math.min(1024, Math.max(64, Math.floor(sNum))) : 160;
  const m = Math.min(16, Math.max(0, Math.floor(Number(margin) || 2)));
  const colorRe = /^(#[0-9a-fA-F]{3,8}|[a-zA-Z]{3,24}|rgba?\([0-9., %\t]+\))$/;
  const safeFg = colorRe.test(String(fg || '')) ? String(fg) : '#0B0F0E';
  const safeBg = colorRe.test(String(bg || '')) ? String(bg) : '#FFFFFF';
  const total = qr.size + m * 2;
  const parts = [];
  for (let r = 0; r < qr.size; r++) {
    const row = qr.modules[r];
    let c = 0;
    while (c < qr.size) {
      if (row[c]) {
        const start = c;
        while (c < qr.size && row[c]) c++;
        parts.push(`M${start + m} ${r + m}h${c - start}v1h-${c - start}z`);
      } else {
        c++;
      }
    }
  }
  const safeLabel = String(label).replace(/["'&<>]/g, '');
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="${safeSize}" height="${safeSize}" ` +
    `viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges" role="img" aria-label="${safeLabel}">` +
    `<rect width="${total}" height="${total}" fill="${safeBg}"/>` +
    `<path d="${parts.join('')}" fill="${safeFg}"/>` +
    `</svg>`
  );
}

module.exports = {
  encodeQrMatrix,
  renderQrSvg,
};
