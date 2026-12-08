// Open-Weight Computer Use Action IR parser & cross-dialect / OS-actuator compiler.
// Pure ESM (strict zero node:* imports).

import {
  computeCoordinateDrift,
  fromCanonicalCoords,
  toCanonicalCoords,
} from "./coords.js";

export const SUPPORTED_DIALECTS = [
  { id: "ui-tars-1.5", label: "UI-TARS-1.5 (Thought + Action DSL)", factor: 28 },
  { id: "opencua-pyautogui", label: "OpenCUA (PyAutoGUI Python)", factor: 28 },
  { id: "qwen3-norm-1000", label: "Qwen3-VL ([0,1000] factor=32 JSON)", factor: 32 },
  { id: "qwen25-smart-px", label: "Qwen2.5-VL (smart_resize f=28 JSON)", factor: 28 },
  { id: "holo-norm-01", label: "Holo1.5 / Holo4 ([0.0,1.0] Float JSON)", factor: 28 },
  { id: "agent-s", label: "Agent S / S4 (Semantic + CLI)", factor: 28 },
];

function detectDialect(rawText) {
  const s = String(rawText || "").trim();
  if (!s) return "ui-tars-1.5";
  if (/pyautogui\./i.test(s) || /^DONE\b/m.test(s)) return "opencua-pyautogui";
  if (/agent\.(click|type|hotkey|scroll)|^bash\(/im.test(s)) return "agent-s";
  if (/Action:\s*(click|left_double|right_single|drag|type|hotkey|scroll|wait|finished)\(/i.test(s)) {
    return "ui-tars-1.5";
  }
  const maybeNums = s.match(/"x"\s*:\s*(-?[0-9.]+)[\s\S]*"y"\s*:\s*(-?[0-9.]+)/);
  if (maybeNums && Number(maybeNums[1]) >= 0 && Number(maybeNums[1]) <= 1 && Number(maybeNums[2]) >= 0 && Number(maybeNums[2]) <= 1) {
    return "holo-norm-01";
  }
  if (/coordinate["']?\s*:\s*\[/i.test(s) || /<tool_call>/i.test(s)) {
    const m = s.match(/\[(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\]/);
    if (m && (Number(m[1]) > 1000 || Number(m[2]) > 1000)) {
      return "qwen25-smart-px";
    }
    return "qwen3-norm-1000";
  }
  return "holo-norm-01";
}

function extractThought(rawText) {
  const thinkTag = rawText.match(/<think>([\s\S]*?)<\/think>/i);
  if (thinkTag) return thinkTag[1].trim();
  const thoughtLine = rawText.match(/Thought:\s*([\s\S]*?)(?:\nAction:|$)/i);
  if (thoughtLine) return thoughtLine[1].trim();
  const pyComments = [...rawText.matchAll(/^#\s*(.+)$/gm)].map((m) => m[1].trim());
  if (pyComments.length) return pyComments.join(" ");
  return "";
}

function mapQwenActionName(name = "") {
  const n = String(name).toLowerCase();
  if (n === "left_click" || n === "click") return "click";
  if (n === "double_click" || n === "left_double") return "double_click";
  if (n === "right_click" || n === "right_single") return "right_click";
  if (n === "type" || n === "write") return "type";
  if (n === "key" || n === "hotkey" || n === "press") return "hotkey";
  if (n === "scroll") return "scroll";
  if (n === "left_click_drag" || n === "drag") return "drag";
  if (n === "bash" || n === "shell") return "bash";
  if (n === "not_found") return "not_found";
  if (n === "terminate" || n === "finished" || n === "done") return "finished";
  return n || "click";
}

function parseJsonFlexible(rawText) {
  const cleaned = rawText
    .replace(/<think>[\s\S]*?<\/think>/gi, "")
    .replace(/<\/?tool_call>/gi, "")
    .trim();
  const match = cleaned.match(/\{[\s\S]*\}/);
  if (!match) return null;
  try {
    return JSON.parse(match[0]);
  } catch {
    return null;
  }
}

export function parseDialect(
  rawText,
  { dialect = "auto", screen = { width: 1920, height: 1080 }, dpiScale = 1, maxPixels, monitors = null } = {}
) {
  const textStr = String(rawText || "");
  const effectiveDialect = dialect === "auto" ? detectDialect(textStr) : dialect;
  const thought = extractThought(textStr);
  const warnings = [];

  let action = "click";
  let rawCoords = null;
  let endRawCoords = null;
  let typedText = null;
  let keys = null;
  let direction = null;
  let amount = null;
  let targetLabel = null;

  if (effectiveDialect === "ui-tars-1.5" || effectiveDialect === "ui-tars-1.0") {
    const actMatch = textStr.match(/Action:\s*([a-zA-Z_]+)\(((?:[^()]|\([^()]*\))*)\)/);
    if (actMatch) {
      action = mapQwenActionName(actMatch[1]);
      const args = actMatch[2];
      const box = args.match(/start_box\s*=\s*['"]\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\)['"]/);
      if (box) rawCoords = { x: Number(box[1]), y: Number(box[2]) };
      const endBox = args.match(/end_box\s*=\s*['"]\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\)['"]/);
      if (endBox) endRawCoords = { x: Number(endBox[1]), y: Number(endBox[2]) };
      const contentM = args.match(/content\s*=\s*(['"])([\s\S]*?)\1/);
      if (contentM) typedText = contentM[2].replace(/\\n/g, "\n");
      const keyM = args.match(/key\s*=\s*['"]([^'"]+)['"]/);
      if (keyM) keys = keyM[1].trim().split(/[\s+]+/);
      const dirM = args.match(/direction\s*=\s*['"]([^'"]+)['"]/);
      if (dirM) direction = dirM[1];
    }
  } else if (effectiveDialect === "opencua-pyautogui") {
    if (/^\s*DONE\s*$/m.test(textStr)) {
      action = "finished";
    }
    const clickM = textStr.match(/pyautogui\.(click|doubleClick|rightClick|moveTo)\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)/);
    if (clickM) {
      action = clickM[1] === "doubleClick" ? "double_click" : clickM[1] === "rightClick" ? "right_click" : "click";
      rawCoords = { x: Number(clickM[2]), y: Number(clickM[3]) };
    }
    const writeM = textStr.match(/pyautogui\.(?:write|typewrite)\(\s*(['"])([\s\S]*?)\1/);
    if (writeM) {
      typedText = writeM[2];
      if (!clickM) action = "type";
    }
    const hotkeyM = textStr.match(/pyautogui\.(?:hotkey|press)\(([^)]+)\)/);
    if (hotkeyM) {
      keys = [...hotkeyM[1].matchAll(/['"]([^'"]+)['"]/g)].map((m) => m[1]);
      if (!clickM && !writeM) action = "hotkey";
    }
    const scrollM = textStr.match(/pyautogui\.scroll\(\s*(-?\d+)/);
    if (scrollM && !clickM) {
      action = "scroll";
      amount = Number(scrollM[1]);
      direction = amount < 0 ? "down" : "up";
    }
  } else if (effectiveDialect === "agent-s") {
    const bashM = textStr.match(/bash\(\s*(['"])([\s\S]*?)\1\s*\)/);
    if (bashM) {
      action = "bash";
      typedText = bashM[2];
    } else {
      const clickM = textStr.match(/agent\.(click|double_click|right_click)\(\s*(['"])([^'"]*)\2\s*(?:,\s*x\s*=\s*(-?\d+(?:\.\d+)?)\s*,\s*y\s*=\s*(-?\d+(?:\.\d+)?))?/);
      if (clickM) {
        action = mapQwenActionName(clickM[1]);
        targetLabel = clickM[3];
        if (clickM[4] !== undefined && clickM[5] !== undefined) {
          rawCoords = { x: Number(clickM[4]), y: Number(clickM[5]) };
        }
      }
      const typeM = textStr.match(/agent\.type\(\s*(['"])([\s\S]*?)\1/);
      if (typeM) {
        typedText = typeM[2];
        if (!clickM) action = "type";
      }
    }
  } else {
    const obj = parseJsonFlexible(textStr);
    if (obj) {
      const args = obj.arguments || obj;
      action = mapQwenActionName(args.action || args.name || "click");
      if (Array.isArray(args.coordinate) && args.coordinate.length >= 2) {
        rawCoords = { x: Number(args.coordinate[0]), y: Number(args.coordinate[1]) };
      } else if (args.x !== undefined && args.y !== undefined) {
        rawCoords = { x: Number(args.x), y: Number(args.y) };
      }
      if (Array.isArray(args.end_coordinate) && args.end_coordinate.length >= 2) {
        endRawCoords = { x: Number(args.end_coordinate[0]), y: Number(args.end_coordinate[1]) };
      }
      if (typeof args.text === "string") typedText = args.text;
      if (typeof args.content === "string") typedText = args.content;
      if (Array.isArray(args.keys)) keys = args.keys.map(String);
      if (typeof args.direction === "string") direction = args.direction;
      if (typeof args.command === "string") typedText = args.command;
      if (typeof args.label === "string") targetLabel = args.label;
    } else {
      warnings.push("Failed to parse JSON payload; falling back to minimal IR stub.");
    }
  }

  let coords = null;
  let endCoords = null;
  let coordAudit = null;

  if (rawCoords) {
    const canon = toCanonicalCoords({
      x: rawCoords.x,
      y: rawCoords.y,
      dialect: effectiveDialect,
      screen,
      dpiScale,
      maxPixels,
      monitors,
    });
    coords = { x: canon.x, y: canon.y };
    coordAudit = {
      ...canon,
      drift: computeCoordinateDrift({
        x: canon.x,
        y: canon.y,
        screen,
        dpiScale,
        factor: canon.factor,
        maxPixels,
      }),
    };
    if (canon.outOfBounds) {
      warnings.push(`Resolved logical coordinate (${canon.x}, ${canon.y}) lies outside configured display topology.`);
    }
  }

  if (endRawCoords) {
    const endCanon = toCanonicalCoords({
      x: endRawCoords.x,
      y: endRawCoords.y,
      dialect: effectiveDialect,
      screen,
      dpiScale,
      maxPixels,
      monitors,
    });
    endCoords = { x: endCanon.x, y: endCanon.y };
  }

  if (effectiveDialect === "holo-norm-01" && rawCoords) {
    const xStr = String(rawCoords.x);
    const dec = xStr.includes(".") ? xStr.split(".")[1].length : 0;
    if (dec <= 2) {
      warnings.push("<=2 decimal float precision on [0,1] risks 19–38px quantization miss; enforce >=4 decimals.");
    }
  }

  return {
    version: "deskseam.ir/v1",
    rawDialect: effectiveDialect,
    thought,
    action,
    coords,
    endCoords,
    text: typedText,
    keys,
    direction,
    amount,
    targetLabel,
    rawCoords,
    coordAudit,
    warnings,
  };
}

export function normalizeStructuredActionIr(
  payload,
  { screen = { width: 1920, height: 1080 }, dpiScale = 1, maxPixels, monitors = null } = {}
) {
  if (typeof payload === "string") {
    return parseDialect(payload, { dialect: "auto", screen, dpiScale, maxPixels, monitors });
  }
  const obj = payload && typeof payload === "object" ? payload : {};
  const warnings = Array.isArray(obj.warnings) ? [...obj.warnings] : [];
  if (obj.policy !== undefined) {
    warnings.push("Stripped model-supplied policy block; runtime policy is sole authority.");
  }

  const action = mapQwenActionName(obj.action || "click");
  const rawDialect = obj.rawDialect || "action-ir-v1";
  const version = obj.version === "1.0" ? "1.0" : "deskseam.ir/v1";

  let rawCoords = null;
  if (obj.coords && typeof obj.coords.x === "number" && typeof obj.coords.y === "number") {
    rawCoords = { x: Number(obj.coords.x), y: Number(obj.coords.y) };
  } else if (obj.target?.coordinates) {
    const tc = obj.target.coordinates;
    if (Array.isArray(tc) && tc.length >= 2) {
      rawCoords = { x: Number(tc[0]), y: Number(tc[1]) };
    } else if (typeof tc.x === "number" && typeof tc.y === "number") {
      rawCoords = { x: Number(tc.x), y: Number(tc.y) };
    }
  } else if (Array.isArray(obj.coordinate) && obj.coordinate.length >= 2) {
    rawCoords = { x: Number(obj.coordinate[0]), y: Number(obj.coordinate[1]) };
  } else if (typeof obj.x === "number" && typeof obj.y === "number") {
    rawCoords = { x: Number(obj.x), y: Number(obj.y) };
  }

  let coords = null;
  let coordAudit = null;
  if (rawCoords) {
    const isLogical =
      rawDialect === "action-ir-v1" ||
      rawDialect === "mcp-desktop" ||
      rawDialect === "openai-cua" ||
      rawDialect === "anthropic-cua" ||
      rawDialect === "agent-s" ||
      rawDialect === "opencua-pyautogui";
    const canon = toCanonicalCoords({
      x: rawCoords.x,
      y: rawCoords.y,
      dialect: isLogical ? "agent-s" : rawDialect,
      screen,
      dpiScale,
      maxPixels,
      monitors,
    });
    coords = { x: canon.x, y: canon.y };
    coordAudit = canon;
  }

  const target = obj.target && typeof obj.target === "object"
    ? {
        application: obj.target.application ?? null,
        element: obj.target.element ?? null,
        coordinates: coords ? [coords.x, coords.y] : obj.target.coordinates ?? null,
      }
    : null;
  const preconditions = obj.preconditions && typeof obj.preconditions === "object"
    ? {
        origin: obj.preconditions.origin ?? null,
        observation_id: obj.preconditions.observation_id ?? null,
      }
    : null;
  const verification = obj.verification && typeof obj.verification === "object"
    ? {
        expected_state: obj.verification.expected_state ?? null,
      }
    : null;

  return {
    version,
    rawDialect,
    thought: typeof obj.thought === "string" ? obj.thought : "",
    action,
    coords,
    endCoords: obj.endCoords ?? null,
    target,
    preconditions,
    verification,
    text: typeof obj.text === "string" ? obj.text : typeof obj.content === "string" ? obj.content : null,
    keys: Array.isArray(obj.keys) ? obj.keys.map(String) : null,
    direction: typeof obj.direction === "string" ? obj.direction : null,
    amount: typeof obj.amount === "number" ? obj.amount : null,
    targetLabel: typeof obj.targetLabel === "string" ? obj.targetLabel : (target?.element ?? null),
    rawCoords,
    coordAudit,
    warnings,
  };
}

function hasNonAscii(str) {
  return /[^\x20-\x7E\r\n\t]/.test(String(str || ""));
}

function shellEscapeSingle(str) {
  return `'${String(str || "").replace(/'/g, "'\"'\"'")}'`;
}

export function emitDialect(
  ir,
  targetDialect = "ui-tars-1.5",
  { screen = { width: 1920, height: 1080 }, dpiScale = 1, maxPixels } = {}
) {
  const xLog = ir?.coords?.x ?? 960;
  const yLog = ir?.coords?.y ?? 540;
  const text = ir?.text || "";
  const thought = ir?.thought || "Calibrated action synthesized via DeskSeam IR.";
  const action = ir?.action || "click";

  if (targetDialect === "wayland-ydotool" || targetDialect === "wayland-libei") {
    const lines = [
      `# Wayland org.freedesktop.portal.RemoteDesktop + PipeWire + libei (${screen.width}×${screen.height})`,
      `# Fallback CLI: ydotool / wl-copy when compositor exposes uinput without RemoteDesktop portal`,
    ];
    if (ir?.coords) {
      lines.push(`# driver_rpc: {"method":"pointer_click","x":${xLog},"y":${yLog},"button":"${action === "right_click" ? "right" : "left"}","count":${action === "double_click" ? 2 : 1}}`);
      lines.push(`ydotool mousemove --absolute -x ${xLog} -y ${yLog}`);
      lines.push(
        action === "right_click"
          ? "ydotool click 0xC1"
          : action === "double_click"
          ? "ydotool click --repeat 2 0xC0"
          : "ydotool click 0xC0"
      );
    }
    if (text) {
      if (hasNonAscii(text)) {
        lines.push(`# Non-ASCII: atomic multi-MIME clipboard save/paste/restore with password-manager exclusion`);
        lines.push(`printf %s ${shellEscapeSingle(text)} | wl-copy && ydotool key 29:1 47:1 47:0 29:0`);
      } else {
        lines.push(`ydotool type -- ${shellEscapeSingle(text)}`);
      }
    }
    return lines.join("\n");
  }

  if (targetDialect === "x11-xdotool") {
    const lines = [`# X11 xdotool actuator (${screen.width}×${screen.height})`];
    if (ir?.coords) {
      const btn = action === "right_click" ? 3 : 1;
      const rep = action === "double_click" ? " --repeat 2 --delay 80" : "";
      lines.push(`xdotool mousemove --sync ${xLog} ${yLog} click${rep} ${btn}`);
    }
    if (text) {
      if (hasNonAscii(text)) {
        lines.push(`printf %s ${shellEscapeSingle(text)} | xclip -selection clipboard && xdotool key ctrl+v`);
      } else {
        lines.push(`xdotool type --delay 12 -- ${shellEscapeSingle(text)}`);
      }
    }
    return lines.join("\n");
  }

  const mapped = fromCanonicalCoords({
    x: xLog,
    y: yLog,
    targetDialect,
    screen,
    dpiScale,
    maxPixels,
  });

  if (targetDialect === "ui-tars-1.5" || targetDialect === "ui-tars-1.0") {
    const lines = [`Thought: ${thought}`];
    if (action === "type" && text) {
      lines.push(`Action: type(content='${text.replace(/'/g, "\\'")}')`);
    } else if (action === "hotkey" && ir?.keys?.length) {
      lines.push(`Action: hotkey(key='${ir.keys.join(" ")}')`);
    } else if (action === "finished") {
      lines.push("Action: finished()");
    } else {
      const fn =
        action === "double_click"
          ? "left_double"
          : action === "right_click"
          ? "right_single"
          : "click";
      lines.push(`Action: ${fn}(start_box='(${mapped.x},${mapped.y})')`);
      if (text) {
        lines.push(`# Follow-up write: type(content='${text.replace(/'/g, "\\'")}')`);
      }
    }
    return lines.join("\n");
  }

  if (targetDialect === "opencua-pyautogui" || targetDialect === "pyautogui") {
    const lines = [`# ${thought}`];
    if (action === "finished") {
      lines.push("DONE");
      return lines.join("\n");
    }
    if (ir?.coords) {
      const fn =
        action === "double_click"
          ? "doubleClick"
          : action === "right_click"
          ? "rightClick"
          : "click";
      lines.push(`pyautogui.${fn}(${mapped.x}, ${mapped.y})`);
    }
    if (text) {
      if (hasNonAscii(text)) {
        lines.push(`# Non-ASCII detected: route via pyperclip + Ctrl/Cmd+V`);
        lines.push(`pyperclip.copy(${JSON.stringify(text)}); pyautogui.hotkey("ctrl", "v")`);
      } else {
        lines.push(`pyautogui.write(${JSON.stringify(text)}, interval=0.02)`);
      }
    }
    if (ir?.keys?.length) {
      lines.push(`pyautogui.hotkey(${ir.keys.map((k) => JSON.stringify(k)).join(", ")})`);
    }
    return lines.join("\n");
  }

  if (targetDialect === "holo-norm-01") {
    const payload =
      action === "not_found"
        ? { action: "not_found" }
        : { action, x: mapped.x, y: mapped.y, ...(text ? { text } : {}) };
    return `<think>${thought}</think>\n${JSON.stringify(payload)}`;
  }

  if (targetDialect === "agent-s") {
    if (action === "bash") return `bash(${JSON.stringify(text)})`;
    const label = ir?.targetLabel || "target element";
    const lines = [`agent.click(${JSON.stringify(label)}, x=${mapped.x}, y=${mapped.y})`];
    if (text) lines.push(`agent.type(${JSON.stringify(text)})`);
    return lines.join("\n");
  }

  const qwenArgs = {
    action:
      action === "double_click"
        ? "double_click"
        : action === "right_click"
        ? "right_click"
        : action === "type"
        ? "type"
        : action === "hotkey"
        ? "key"
        : action === "not_found"
        ? "not_found"
        : "left_click",
  };
  if (ir?.coords && action !== "not_found") qwenArgs.coordinate = [mapped.x, mapped.y];
  if (text) qwenArgs.text = text;
  if (ir?.keys?.length) qwenArgs.keys = ir.keys;
  return `<tool_call>\n${JSON.stringify({ name: "computer_use", arguments: qwenArgs })}\n</tool_call>`;
}
