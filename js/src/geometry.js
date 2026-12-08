// Exact IEEE-754 coordinate geometry, InternVL dynamic tiling, AnyRes letterbox unpadding,
// 2-Pass Coarse-to-Fine RoI Zoom math, and OLS 5-point affine fiducial calibration solver.
// Pure ESM (strict zero node:* imports).

const MAX_ASPECT_RATIO = 200;

export function roundHalfToEven(x) {
  const n = Number(x);
  if (!Number.isFinite(n)) return 0;
  const fl = Math.floor(n);
  const diff = n - fl;
  const EPS = 1e-12;
  if (Math.abs(diff - 0.5) < EPS) {
    // Even check works for negative and positive integers cleanly
    return Math.abs(fl % 2) === 0 ? fl : fl + 1;
  }
  return Math.round(n);
}

export function smartResize({
  width,
  height,
  factor = 28,
  minPixels = 4 * factor * factor,
  maxPixels = 1280 * factor * factor,
} = {}) {
  const f = Math.max(1, Number(factor) || 28);
  const w = Math.max(1, Number(width) || 1920);
  const h = Math.max(1, Number(height) || 1080);
  const effMin = minPixels ?? 4 * f * f;
  const effMax = maxPixels ?? 1280 * f * f;

  if (Math.max(w, h) / Math.min(w, h) > MAX_ASPECT_RATIO) {
    throw new Error(`Extreme aspect ratio exceeds ${MAX_ASPECT_RATIO}: ${w}x${h}`);
  }

  let hBar = roundHalfToEven(h / f) * f;
  let wBar = roundHalfToEven(w / f) * f;

  if (hBar * wBar > effMax) {
    const beta = Math.sqrt((h * w) / effMax);
    hBar = Math.max(f, Math.floor(h / beta / f) * f);
    wBar = Math.max(f, Math.floor(w / beta / f) * f);
  } else if (hBar * wBar < effMin) {
    const beta = Math.sqrt(effMin / (h * w));
    hBar = Math.ceil((h * beta) / f) * f;
    wBar = Math.ceil((w * beta) / f) * f;
  }

  hBar = Math.max(f, hBar);
  wBar = Math.max(f, wBar);

  return {
    width: wBar,
    height: hBar,
    factor: f,
    tokens: (wBar / f) * (hBar / f),
    aspectOriginal: Number((w / h).toFixed(5)),
    aspectResized: Number((wBar / hBar).toFixed(5)),
  };
}

export function internvlDynamicTiles({
  width = 1920,
  height = 1080,
  tileSize = 448,
  minTiles = 1,
  maxTiles = 12,
} = {}) {
  const w = Math.max(1, Number(width) || 1920);
  const h = Math.max(1, Number(height) || 1080);
  const targetRatio = w / h;

  const candidates = [];
  for (let n = minTiles; n <= maxTiles; n += 1) {
    for (let cols = 1; cols <= n; cols += 1) {
      if (n % cols === 0) {
        const rows = n / cols;
        candidates.push([cols, rows]);
      }
    }
  }

  let best = [1, 1];
  let bestDiff = Infinity;
  let bestArea = -1;

  for (const [cols, rows] of candidates) {
    const ratio = cols / rows;
    const diff = Math.abs(targetRatio - ratio);
    const area = cols * rows * tileSize * tileSize;
    if (diff < bestDiff - 1e-9) {
      bestDiff = diff;
      bestArea = area;
      best = [cols, rows];
    } else if (Math.abs(diff - bestDiff) < 1e-9) {
      if (area > 0.5 * w * h && area > bestArea) {
        bestArea = area;
        best = [cols, rows];
      }
    }
  }

  const [cols, rows] = best;
  const targetWidth = cols * tileSize;
  const targetHeight = rows * tileSize;
  return {
    cols,
    rows,
    tiles: cols * rows,
    withThumbnailTiles: cols * rows + 1,
    tileSize,
    targetWidth,
    targetHeight,
    aspectRatioDiff: Number(bestDiff.toFixed(5)),
  };
}

export function unpadLetterbox({
  x,
  y,
  srcWidth,
  srcHeight,
  targetWidth,
  targetHeight,
}) {
  const sw = Math.max(1, Number(srcWidth) || 1920);
  const sh = Math.max(1, Number(srcHeight) || 1080);
  const tw = Math.max(1, Number(targetWidth) || 1024);
  const th = Math.max(1, Number(targetHeight) || 1024);

  const scale = Math.min(tw / sw, th / sh);
  const contentW = sw * scale;
  const contentH = sh * scale;
  const padX = (tw - contentW) / 2;
  const padY = (th - contentH) / 2;

  const origX = (Number(x) - padX) / scale;
  const origY = (Number(y) - padY) / scale;
  return {
    x: roundHalfToEven(Math.min(sw, Math.max(0, origX))),
    y: roundHalfToEven(Math.min(sh, Math.max(0, origY))),
    padX: Number(padX.toFixed(2)),
    padY: Number(padY.toFixed(2)),
    scale: Number(scale.toFixed(6)),
    insideContent: origX >= 0 && origX <= sw && origY >= 0 && origY <= sh,
  };
}

export function quantizationErrorBound({
  decimals = 2,
  screenWidth = 3840,
  screenHeight = 2160,
} = {}) {
  const stepNorm = 10 ** (-Math.max(0, Math.min(8, Number(decimals) || 2)));
  const stepPxX = stepNorm * screenWidth;
  const stepPxY = stepNorm * screenHeight;
  const worstCaseErrorPx = Math.round(Math.hypot(stepPxX / 2, stepPxY / 2) * 100) / 100;
  return {
    decimals,
    stepNorm,
    stepPxX: Number(stepPxX.toFixed(2)),
    stepPxY: Number(stepPxY.toFixed(2)),
    worstCaseErrorPx,
  };
}

export function computeRoiCrop({
  coarseX,
  coarseY,
  screenWidth = 1920,
  screenHeight = 1080,
  cropSize = 512,
} = {}) {
  const sw = Math.max(64, Number(screenWidth) || 1920);
  const sh = Math.max(64, Number(screenHeight) || 1080);
  const w = Math.min(sw, Math.max(64, Number(cropSize) || 512));
  const h = Math.min(sh, Math.max(64, Number(cropSize) || 512));

  const cx = Math.min(sw, Math.max(0, Number(coarseX) || sw / 2));
  const cy = Math.min(sh, Math.max(0, Number(coarseY) || sh / 2));

  const x1 = Math.max(0, Math.min(sw - w, Math.round(cx - w / 2)));
  const y1 = Math.max(0, Math.min(sh - h, Math.round(cy - h / 2)));
  return {
    x1,
    y1,
    x2: x1 + w,
    y2: y1 + h,
    width: w,
    height: h,
    coarseCenter: { x: Math.round(cx), y: Math.round(cy) },
    nativeScaleFactor: 1.0,
  };
}

export function mapFineToFull({
  fineX,
  fineY,
  crop,
  cropModelWidth,
  cropModelHeight,
  coordMode = "px",
} = {}) {
  const cw = crop?.width || 512;
  const ch = crop?.height || 512;
  let localX = 0;
  let localY = 0;

  if (coordMode === "norm-1000") {
    localX = (Number(fineX) / 1000) * cw;
    localY = (Number(fineY) / 1000) * ch;
  } else if (coordMode === "norm-01") {
    localX = Number(fineX) * cw;
    localY = Number(fineY) * ch;
  } else {
    const mw = cropModelWidth || cw;
    const mh = cropModelHeight || ch;
    localX = (Number(fineX) / mw) * cw;
    localY = (Number(fineY) / mh) * ch;
  }

  return {
    x: roundHalfToEven(crop.x1 + Math.min(cw, Math.max(0, localX))),
    y: roundHalfToEven(crop.y1 + Math.min(ch, Math.max(0, localY))),
    localCropPx: { x: Number(localX.toFixed(2)), y: Number(localY.toFixed(2)) },
  };
}

function solve3x3(A, b) {
  const m = A.map((row, idx) => [...row, b[idx]]);
  for (let col = 0; col < 3; col += 1) {
    let pivot = col;
    for (let row = col + 1; row < 3; row += 1) {
      if (Math.abs(m[row][col]) > Math.abs(m[pivot][col])) {
        pivot = row;
      }
    }
    [m[col], m[pivot]] = [m[pivot], m[col]];
    const diag = m[col][col];
    if (Math.abs(diag) < 1e-10) {
      return null;
    }
    for (let j = col; j < 4; j += 1) m[col][j] /= diag;
    for (let row = 0; row < 3; row += 1) {
      if (row !== col) {
        const factor = m[row][col];
        for (let j = col; j < 4; j += 1) {
          m[row][j] -= factor * m[col][j];
        }
      }
    }
  }
  return [m[0][3], m[1][3], m[2][3]];
}

export function solveAffineCalibration(expectedPts = [], observedPts = []) {
  const n = Math.min(expectedPts.length, observedPts.length);
  if (n < 3) {
    throw new Error("At least 3 fiducial correspondences required to solve 2D affine calibration.");
  }

  const XTX = [
    [0, 0, 0],
    [0, 0, 0],
    [0, 0, 0],
  ];
  const XTyX = [0, 0, 0];
  const XTyY = [0, 0, 0];

  for (let i = 0; i < n; i += 1) {
    const ox = Number(observedPts[i].x);
    const oy = Number(observedPts[i].y);
    const ex = Number(expectedPts[i].x);
    const ey = Number(expectedPts[i].y);
    const row = [ox, oy, 1];
    for (let r = 0; r < 3; r += 1) {
      for (let c = 0; c < 3; c += 1) {
        XTX[r][c] += row[r] * row[c];
      }
      XTyX[r] += row[r] * ex;
      XTyY[r] += row[r] * ey;
    }
  }

  const coefX = solve3x3(XTX, XTyX) || [1, 0, 0];
  const coefY = solve3x3(XTX, XTyY) || [0, 1, 0];

  let sqErr = 0;
  for (let i = 0; i < n; i += 1) {
    const ox = Number(observedPts[i].x);
    const oy = Number(observedPts[i].y);
    const px = coefX[0] * ox + coefX[1] * oy + coefX[2];
    const py = coefY[0] * ox + coefY[1] * oy + coefY[2];
    sqErr += (px - expectedPts[i].x) ** 2 + (py - expectedPts[i].y) ** 2;
  }
  const rmsePx = Number(Math.sqrt(sqErr / n).toFixed(4));

  return {
    matrix: [
      coefX.map((v) => Number(v.toFixed(6))),
      coefY.map((v) => Number(v.toFixed(6))),
    ],
    rmsePx,
    scaleX: Number(Math.hypot(coefX[0], coefX[1]).toFixed(6)),
    scaleY: Number(Math.hypot(coefY[0], coefY[1]).toFixed(6)),
    offsetX: Number(coefX[2].toFixed(2)),
    offsetY: Number(coefY[2].toFixed(2)),
    apply(x, y) {
      return {
        x: roundHalfToEven(coefX[0] * x + coefX[1] * y + coefX[2]),
        y: roundHalfToEven(coefY[0] * x + coefY[1] * y + coefY[2]),
      };
    },
  };
}
