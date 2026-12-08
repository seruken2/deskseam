// Signed Multi-Monitor Virtual Desktop Topology Helpers
// Supports negative secondary monitor offsets (e.g. left/top displays x < 0, y < 0).
// Pure ESM (zero node:* imports).

export function normalizeTopology(monitors, fallbackScreen = { width: 1920, height: 1080 }, fallbackDpi = 1) {
  if (Array.isArray(monitors) && monitors.length > 0) {
    return monitors.map((m, idx) => ({
      id: m.id || `display-${idx}`,
      x: Number(m.x) || 0,
      y: Number(m.y) || 0,
      width: Math.max(1, Number(m.width) || 1920),
      height: Math.max(1, Number(m.height) || 1080),
      dpiScale: Math.max(0.5, Number(m.dpiScale ?? fallbackDpi) || 1),
      primary: Boolean(m.primary ?? idx === 0),
    }));
  }
  return [
    {
      id: "primary",
      x: 0,
      y: 0,
      width: Math.max(1, Number(fallbackScreen?.width) || 1920),
      height: Math.max(1, Number(fallbackScreen?.height) || 1080),
      dpiScale: Math.max(0.5, Number(fallbackDpi) || 1),
      primary: true,
    },
  ];
}

export function findMonitorAtPoint(x, y, monitors) {
  const list = normalizeTopology(monitors);
  const px = Number(x);
  const py = Number(y);
  for (const m of list) {
    if (px >= m.x && px <= m.x + m.width && py >= m.y && py <= m.y + m.height) {
      return m;
    }
  }
  return null;
}

export function isPointInTopology(x, y, monitors, fallbackScreen = { width: 1920, height: 1080 }) {
  const list = normalizeTopology(monitors, fallbackScreen);
  return Boolean(findMonitorAtPoint(x, y, list));
}

export function virtualDesktopBounds(monitors, fallbackScreen = { width: 1920, height: 1080 }) {
  const list = normalizeTopology(monitors, fallbackScreen);
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const m of list) {
    minX = Math.min(minX, m.x);
    minY = Math.min(minY, m.y);
    maxX = Math.max(maxX, m.x + m.width);
    maxY = Math.max(maxY, m.y + m.height);
  }
  return {
    minX,
    minY,
    maxX,
    maxY,
    totalWidth: maxX - minX,
    totalHeight: maxY - minY,
    monitorCount: list.length,
  };
}
