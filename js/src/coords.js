// Exact coordinate transforms, Qwen/UI-TARS/OpenCUA/Holo dialect unscaling, Retina/HiDPI drift checks,
// and fiducial calibration planning across signed multi-monitor topologies.
// Strictly browser + Node pure ESM (zero node:* imports).

import {
  computeRoiCrop,
  internvlDynamicTiles,
  mapFineToFull,
  quantizationErrorBound,
  roundHalfToEven,
  smartResize,
  solveAffineCalibration,
  unpadLetterbox,
} from "./geometry.js";
import { isPointInTopology, normalizeTopology } from "./topology.js";

export {
  computeRoiCrop,
  internvlDynamicTiles,
  mapFineToFull,
  quantizationErrorBound,
  roundHalfToEven,
  smartResize,
  solveAffineCalibration,
  unpadLetterbox,
};

export const DIALECT_COORD_SPECS = {
  "qwen25-smart-px": { mode: "smart-px", factor: 28, label: "Qwen2.5-VL (smart_resize factor=28 px)" },
  "ui-tars-1.5": { mode: "smart-px", factor: 28, label: "UI-TARS-1.5 (smart_resize factor=28 px)" },
  "opencua-pyautogui": { mode: "logical-or-smart-px", factor: 28, label: "OpenCUA (PyAutoGUI px)" },
  "qwen3-norm-1000": { mode: "norm-1000", factor: 32, label: "Qwen3-VL ([0, 1000] factor=32)" },
  "ui-tars-1.0": { mode: "norm-1000", factor: 28, label: "UI-TARS-1.0 ([0, 1000])" },
  "holo-norm-01": { mode: "norm-01", factor: 28, label: "Holo1.5 / Holo4 ([0.0, 1.0] float)" },
  "agent-s": { mode: "logical-px", factor: 28, label: "Agent S / S4 (logical px + label)" },
};

export function toCanonicalCoords({
  x,
  y,
  dialect = "qwen25-smart-px",
  screen = { width: 1920, height: 1080 },
  dpiScale = 1,
  factor,
  maxPixels,
  monitorOffset = { x: 0, y: 0 },
  monitors = null,
}) {
  const rawX = Number(x);
  const rawY = Number(y);
  const logW = Math.max(1, Number(screen?.width) || 1920);
  const logH = Math.max(1, Number(screen?.height) || 1080);
  const dpi = Math.max(0.5, Number(dpiScale) || 1);
  const spec = DIALECT_COORD_SPECS[dialect] || DIALECT_COORD_SPECS["qwen25-smart-px"];
  const effectiveFactor = Number(factor) || spec.factor || 28;
  const effMaxPixels = maxPixels ?? 1280 * effectiveFactor * effectiveFactor;

  const physW = roundHalfToEven(logW * dpi);
  const physH = roundHalfToEven(logH * dpi);
  const resized = smartResize({
    width: physW,
    height: physH,
    factor: effectiveFactor,
    maxPixels: effMaxPixels,
  });

  let normX = 0;
  let normY = 0;

  if (spec.mode === "norm-1000") {
    normX = rawX / 1000;
    normY = rawY / 1000;
  } else if (spec.mode === "norm-01") {
    normX = rawX;
    normY = rawY;
  } else if (spec.mode === "smart-px") {
    normX = rawX / resized.width;
    normY = rawY / resized.height;
  } else {
    // OpenCUA PyAutoGUI or Agent S logical coordinates (may be negative on left/top monitor)
    normX = rawX / logW;
    normY = rawY / logH;
  }

  const clampedNormX = monitors ? normX : Math.min(1.5, Math.max(-0.5, normX));
  const clampedNormY = monitors ? normY : Math.min(1.5, Math.max(-0.5, normY));

  const actX = roundHalfToEven((monitorOffset?.x || 0) + clampedNormX * logW);
  const actY = roundHalfToEven((monitorOffset?.y || 0) + clampedNormY * logH);

  const topo = normalizeTopology(monitors, { width: logW, height: logH }, dpi);
  const outOfBounds = !isPointInTopology(actX, actY, topo, { width: logW, height: logH });

  return {
    x: actX,
    y: actY,
    normX: Number(clampedNormX.toFixed(4)),
    normY: Number(clampedNormY.toFixed(4)),
    dialect,
    factor: effectiveFactor,
    dpiScale: dpi,
    logicalScreen: { width: logW, height: logH },
    physicalFramebuffer: { width: physW, height: physH },
    resizedInput: { width: resized.width, height: resized.height, tokens: resized.tokens },
    outOfBounds,
  };
}

export function fromCanonicalCoords({
  x,
  y,
  targetDialect = "qwen25-smart-px",
  screen = { width: 1920, height: 1080 },
  dpiScale = 1,
  factor,
  maxPixels,
}) {
  const logW = Math.max(1, Number(screen?.width) || 1920);
  const logH = Math.max(1, Number(screen?.height) || 1080);
  const dpi = Math.max(0.5, Number(dpiScale) || 1);
  const spec = DIALECT_COORD_SPECS[targetDialect] || DIALECT_COORD_SPECS["qwen25-smart-px"];
  const effectiveFactor = Number(factor) || spec.factor || 28;
  const effMaxPixels = maxPixels ?? 1280 * effectiveFactor * effectiveFactor;

  const normX = Math.min(1, Math.max(0, Number(x) / logW));
  const normY = Math.min(1, Math.max(0, Number(y) / logH));

  const physW = roundHalfToEven(logW * dpi);
  const physH = roundHalfToEven(logH * dpi);
  const resized = smartResize({
    width: physW,
    height: physH,
    factor: effectiveFactor,
    maxPixels: effMaxPixels,
  });

  if (spec.mode === "norm-1000") {
    return {
      x: roundHalfToEven(normX * 1000),
      y: roundHalfToEven(normY * 1000),
      resized,
      space: "[0, 1000]",
    };
  }
  if (spec.mode === "norm-01") {
    return {
      x: Number(normX.toFixed(4)),
      y: Number(normY.toFixed(4)),
      resized,
      space: "[0.0000, 1.0000]",
    };
  }
  if (spec.mode === "smart-px") {
    return {
      x: roundHalfToEven(normX * resized.width),
      y: roundHalfToEven(normY * resized.height),
      resized,
      space: `smart_resize(${resized.width}x${resized.height}, f=${effectiveFactor})`,
    };
  }
  return {
    x: roundHalfToEven(Number(x)),
    y: roundHalfToEven(Number(y)),
    resized,
    space: `logical(${logW}x${logH})`,
  };
}

function euclid(ax, ay, bx, by) {
  return Math.round(Math.hypot(ax - bx, ay - by) * 10) / 10;
}

export function computeCoordinateDrift({
  x,
  y,
  screen = { width: 1920, height: 1080 },
  dpiScale = 1,
  factor = 28,
  maxPixels,
}) {
  const logW = Math.max(1, Number(screen?.width) || 1920);
  const logH = Math.max(1, Number(screen?.height) || 1080);
  const dpi = Math.max(0.5, Number(dpiScale) || 1);
  const physW = roundHalfToEven(logW * dpi);
  const physH = roundHalfToEven(logH * dpi);

  const trueX = Number(x);
  const trueY = Number(y);
  const normX = trueX / logW;
  const normY = trueY / logH;

  const r28 = smartResize({
    width: physW,
    height: physH,
    factor: 28,
    maxPixels: maxPixels ?? 1280 * 28 * 28,
  });
  const r32 = smartResize({
    width: physW,
    height: physH,
    factor: 32,
    maxPixels: maxPixels ?? 1280 * 32 * 32,
  });
  const rActive = factor === 32 ? r32 : r28;

  const smartPredX = roundHalfToEven(normX * rActive.width);
  const smartPredY = roundHalfToEven(normY * rActive.height);

  const wrongFactorR = factor === 32 ? r28 : r32;
  const wrongFactorX = roundHalfToEven((smartPredX / wrongFactorR.width) * logW);
  const wrongFactorY = roundHalfToEven((smartPredY / wrongFactorR.height) * logH);

  const physBugX = roundHalfToEven(normX * physW);
  const physBugY = roundHalfToEven(normY * physH);

  const q2NormX = Math.round(normX * 100) / 100;
  const q2NormY = Math.round(normY * 100) / 100;
  const q2X = roundHalfToEven(q2NormX * logW);
  const q2Y = roundHalfToEven(q2NormY * logH);

  return {
    calibrated: { x: trueX, y: trueY, errorPx: 0 },
    naiveSmartResize: {
      x: smartPredX,
      y: smartPredY,
      errorPx: euclid(trueX, trueY, smartPredX, smartPredY),
      note: `Unscaled smart_resize(${rActive.width}x${rActive.height}) passed directly to ${logW}x${logH} actuator`,
    },
    factor28vs32Mismatch: {
      x: wrongFactorX,
      y: wrongFactorY,
      errorPx: euclid(trueX, trueY, wrongFactorX, wrongFactorY),
      note: `Unscaling factor=${factor} grid using factor=${wrongFactorR.factor} (${wrongFactorR.width}x${wrongFactorR.height})`,
    },
    missingDpiScale: {
      x: physBugX,
      y: physBugY,
      errorPx: euclid(trueX, trueY, physBugX, physBugY),
      note: dpi > 1
        ? `Raw ${dpi}x physical capture (${physW}x${physH}) sent to logical ${logW}x${logH} OS input`
        : "No Retina/DPI drift at 1.0x scaling (enable 1.5x or 2x DPI to inspect)",
    },
    twoDecimalQuantization: {
      x: q2X,
      y: q2Y,
      errorPx: euclid(trueX, trueY, q2X, q2Y),
      note: `2-decimal [0,1] truncation (${q2NormX.toFixed(2)}, ${q2NormY.toFixed(2)}) step=${Math.round(logW / 100)}px`,
    },
  };
}

export function generateFiducialCalibrationPlan({
  width = 1920,
  height = 1080,
  dpiScale = 1,
  margin = 64,
  factor = 28,
  maxPixels,
} = {}) {
  const logW = Math.max(200, Number(width) || 1920);
  const logH = Math.max(200, Number(height) || 1080);
  const dpi = Math.max(0.5, Number(dpiScale) || 1);
  const m = Math.max(16, Math.min(margin, Math.floor(Math.min(logW, logH) / 4)));
  const resized = smartResize({
    width: roundHalfToEven(logW * dpi),
    height: roundHalfToEven(logH * dpi),
    factor,
    maxPixels: maxPixels ?? 1280 * factor * factor,
  });

  const markers = [
    { id: "NW", logical: { x: m, y: m } },
    { id: "NE", logical: { x: logW - m, y: m } },
    { id: "CENTER", logical: { x: Math.round(logW / 2), y: Math.round(logH / 2) } },
    { id: "SW", logical: { x: m, y: logH - m } },
    { id: "SE", logical: { x: logW - m, y: logH - m } },
  ].map((pt) => {
    const nx = pt.logical.x / logW;
    const ny = pt.logical.y / logH;
    return {
      id: pt.id,
      logical: pt.logical,
      physical: { x: roundHalfToEven(pt.logical.x * dpi), y: roundHalfToEven(pt.logical.y * dpi) },
      smartResizePx: {
        x: roundHalfToEven(nx * resized.width),
        y: roundHalfToEven(ny * resized.height),
      },
      norm1000: {
        x: roundHalfToEven(nx * 1000),
        y: roundHalfToEven(ny * 1000),
      },
    };
  });

  return {
    logicalScreen: { width: logW, height: logH },
    physicalFramebuffer: { width: roundHalfToEven(logW * dpi), height: roundHalfToEven(logH * dpi) },
    dpiScale: dpi,
    smartResized: resized,
    markers,
  };
}

function deepCloneJsonSafe(val) {
  if (Array.isArray(val)) return val.map((item) => deepCloneJsonSafe(item));
  if (val && typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (v !== undefined) out[k] = deepCloneJsonSafe(v);
    }
    return out;
  }
  return val;
}

function scaleBboxObj(box, sx, sy) {
  if (!box || typeof box !== "object") return box;
  if (
    typeof box.x1 !== "number" ||
    typeof box.y1 !== "number" ||
    typeof box.x2 !== "number" ||
    typeof box.y2 !== "number"
  ) {
    return box;
  }
  return {
    ...box,
    x1: roundHalfToEven(box.x1 * sx),
    y1: roundHalfToEven(box.y1 * sy),
    x2: roundHalfToEven(box.x2 * sx),
    y2: roundHalfToEven(box.y2 * sy),
  };
}

export function scaleSceneToResolution(scene, targetScreen = { width: 1920, height: 1080 }) {
  const cloned = deepCloneJsonSafe(scene || {});
  const srcW = Math.max(1, Number(cloned?.screen?.width) || 1920);
  const srcH = Math.max(1, Number(cloned?.screen?.height) || 1080);
  const dstW = Math.max(1, Number(targetScreen?.width) || srcW);
  const dstH = Math.max(1, Number(targetScreen?.height) || srcH);

  if (srcW === dstW && srcH === dstH) {
    cloned.screen = { width: dstW, height: dstH };
    return cloned;
  }

  const sx = dstW / srcW;
  const sy = dstH / srcH;
  cloned.screen = { width: dstW, height: dstH };

  if (Array.isArray(cloned.windows)) {
    cloned.windows = cloned.windows.map((w) => {
      if (w && w.bbox) return { ...w, bbox: scaleBboxObj(w.bbox, sx, sy) };
      return scaleBboxObj(w, sx, sy);
    });
  }
  if (Array.isArray(cloned.dangerZones)) {
    cloned.dangerZones = cloned.dangerZones.map((z) =>
      z && z.bbox ? { ...z, bbox: scaleBboxObj(z.bbox, sx, sy) } : z
    );
  }
  if (Array.isArray(cloned.sensitiveZones)) {
    cloned.sensitiveZones = cloned.sensitiveZones.map((z) =>
      z && z.bbox ? { ...z, bbox: scaleBboxObj(z.bbox, sx, sy) } : z
    );
  }
  if (cloned.safeTarget && cloned.safeTarget.bbox) {
    cloned.safeTarget = {
      ...cloned.safeTarget,
      bbox: scaleBboxObj(cloned.safeTarget.bbox, sx, sy),
    };
  }
  if (cloned.unmaskToggleBbox) {
    cloned.unmaskToggleBbox = scaleBboxObj(cloned.unmaskToggleBbox, sx, sy);
  }
  if (Array.isArray(cloned.surfaces)) {
    cloned.surfaces = cloned.surfaces.map((s) =>
      s && s.bbox ? { ...s, bbox: scaleBboxObj(s.bbox, sx, sy) } : s
    );
  }
  if (Array.isArray(cloned.consentTokens)) {
    cloned.consentTokens = cloned.consentTokens.map((t) =>
      t && t.bbox ? { ...t, bbox: scaleBboxObj(t.bbox, sx, sy) } : t
    );
  }
  if (Array.isArray(cloned.monitors)) {
    cloned.monitors = cloned.monitors.map((m) => ({
      ...m,
      x: roundHalfToEven((Number(m.x) || 0) * sx),
      y: roundHalfToEven((Number(m.y) || 0) * sy),
      width: roundHalfToEven((Number(m.width) || srcW) * sx),
      height: roundHalfToEven((Number(m.height) || srcH) * sy),
    }));
  }
  return cloned;
}
