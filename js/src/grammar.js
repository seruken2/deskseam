// Constrained-Decoding GBNF Compiler (Integer Ranges, Taint-Coupled allowBash=false, Safe PyAutoGUI)
// + vLLM v1 / SGLang Request Builders
// Pure ESM (strict zero node:* imports).

export function integerRangeToGbnf(minVal = 0, maxVal = 1920) {
  const lo = Math.min(minVal, maxVal);
  const hi = Math.max(minVal, maxVal);
  if (lo < 0) {
    if (hi < 0) {
      return `"-" (${positiveRangeGbnf(Math.abs(hi), Math.abs(lo))})`;
    }
    return `( "-" (${positiveRangeGbnf(1, Math.abs(lo))}) | ${positiveRangeGbnf(0, hi)} )`;
  }
  return positiveRangeGbnf(lo, hi);
}

function positiveRangeGbnf(lo, hi) {
  const sLo = String(lo);
  const sHi = String(hi);
  if (lo === hi) return `"${sLo}"`;
  if (hi <= 9) return `[${sLo}-${sHi}]`;
  const len = sHi.length;
  const parts = [];
  // Generate length-bucketed exact alternation
  const minLen = sLo.length;
  for (let l = minLen; l <= len; l += 1) {
    if (l === 1) {
      const a = lo;
      const b = Math.min(9, hi);
      parts.push(`[${a}-${b}]`);
    } else {
      const lowBound = l === minLen ? sLo : "1" + "0".repeat(l - 1);
      const highBound = l === len ? sHi : "9".repeat(l);
      parts.push(boundedSameLenGbnf(lowBound, highBound));
    }
  }
  return parts.length === 1 ? parts[0] : `( ${parts.join(" | ")} )`;
}

function boundedSameLenGbnf(a, b) {
  if (a === b) return `"${a}"`;
  if (a.length === 1) return `[${a}-${b}]`;
  const firstA = Number(a[0]);
  const firstB = Number(b[0]);
  const restLen = a.length - 1;
  const allZero = "0".repeat(restLen);
  const allNine = "9".repeat(restLen);
  const digitAny = "[0-9]".repeat(restLen);

  if (firstA === firstB) {
    return `"${firstA}" ${boundedSameLenGbnf(a.slice(1), b.slice(1))}`;
  }
  const branches = [];
  if (a.slice(1) === allZero) {
    if (firstB - firstA > 1) {
      branches.push(`[${firstA}-${firstB - 1}] ${digitAny}`);
    } else {
      branches.push(`"${firstA}" ${digitAny}`);
    }
  } else {
    branches.push(`"${firstA}" ${boundedSameLenGbnf(a.slice(1), allNine)}`);
    if (firstB - firstA > 1) {
      branches.push(`[${firstA + 1}-${firstB - 1}] ${digitAny}`);
    }
  }
  if (b.slice(1) === allNine) {
    branches.push(`"${firstB}" ${digitAny}`);
  } else {
    branches.push(`"${firstB}" ${boundedSameLenGbnf(allZero, b.slice(1))}`);
  }
  return branches.length === 1 ? branches[0] : `( ${branches.join(" | ")} )`;
}

export function buildActionIrGbnf({
  screenW = 1920,
  screenH = 1080,
  dialect = "qwen3-norm-1000",
  allowBash = false,
  decimalPlaces = 4,
} = {}) {
  const isNorm1000 = dialect === "qwen3-norm-1000" || dialect === "ui-tars-1.0";
  const isFloat01 = dialect === "holo-norm-01";
  const minDec = Math.max(4, Number(decimalPlaces) || 4);

  const coordPairRule = isNorm1000
    ? `x_coord ::= ${integerRangeToGbnf(0, 1000)}\ny_coord ::= ${integerRangeToGbnf(0, 1000)}`
    : isFloat01
    ? `float01 ::= ("0." ${"[0-9]".repeat(minDec)}) | ("1." "${"0".repeat(minDec)}")\nx_coord ::= float01\ny_coord ::= float01`
    : `x_coord ::= ${integerRangeToGbnf(0, screenW)}\ny_coord ::= ${integerRangeToGbnf(0, screenH)}`;

  const actionEnums = [
    '"\\"click\\""',
    '"\\"double_click\\""',
    '"\\"right_click\\""',
    '"\\"type\\""',
    '"\\"hotkey\\""',
    '"\\"scroll\\""',
    '"\\"not_found\\""',
    '"\\"finished\\""',
  ];
  if (allowBash) {
    actionEnums.push('"\\"bash\\""');
  }

  return `# DeskSeam Constrained-Decoding GBNF (${dialect}, allowBash=${allowBash})
root ::= "{" ws "\\"action\\":" ws action_enum ("," ws "\\"coordinate\\":" ws "[" ws x_coord "," ws y_coord ws "]")? ("," ws "\\"text\\":" ws safe_string)? ws "}"
action_enum ::= ${actionEnums.join(" | ")}
${coordPairRule}
safe_string ::= "\\"" [^"\\\\\\x00-\\x1f\\x7f]* "\\""
ws ::= [ \\t\\n]*
`;
}

export function buildPyAutoGuiSafeGbnf({ screenW = 1920, screenH = 1080 } = {}) {
  const xRule = integerRangeToGbnf(0, screenW);
  const yRule = integerRangeToGbnf(0, screenH);
  return `# DeskSeam Strict PyAutoGUI Whitelist GBNF (pointer/keyboard primitives only)
root ::= call_stmt | "DONE"
call_stmt ::= "pyautogui." (ptr_call | write_call | hotkey_call | scroll_call)
ptr_call ::= ("click" | "doubleClick" | "rightClick" | "moveTo") "(" x_val "," " "* y_val ")"
write_call ::= "write(\\"" safe_ascii "\\", interval=0.02)"
hotkey_call ::= "hotkey(" key_lit ("," " "* key_lit)* ")"
scroll_call ::= "scroll(" ("-"? [1-9] [0-9]?) ")"
x_val ::= ${xRule}
y_val ::= ${yRule}
key_lit ::= "\\"" [a-z0-9_]+ "\\""
safe_ascii ::= [A-Za-z0-9 ._:/@,-]{1,128}
`;
}

export function buildInferenceRequest({
  engine = "vllm",
  model = "xlangai/OpenCUA-7B",
  messages = [{ role: "user", content: "Click Submit." }],
  grammar = "",
} = {}) {
  if (engine === "sglang") {
    return {
      model,
      messages,
      temperature: 0.0,
      max_tokens: 256,
      ebnf: grammar,
    };
  }
  return {
    model,
    messages,
    temperature: 0.0,
    max_tokens: 256,
    guided_decoding_backend: "xgrammar",
    guided_grammar: grammar,
  };
}
