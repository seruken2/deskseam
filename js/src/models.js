// Verified Late-2026 Open-Weight Computer Use Model Catalog & Visual Context / RadixAttention Estimator
// Strictly pure ESM (zero node:* imports).

import { smartResize } from "./geometry.js";
import { simulatePrefixCache } from "./context.js";

export const OPEN_CUA_MODELS = [
  {
    id: "ui-mate-27b",
    name: "UI-Mate-27B",
    org: "Tencent",
    hfRepo: "Tencent-UI-Mate/UI-Mate-27B",
    paramsB: 27,
    activeParamsB: 27,
    paradigm: "End-to-End RL CUA (2026 SOTA)",
    backbone: "Qwen3.5-VL-27B / Patch-16",
    patchFactor: 32,
    dialect: "qwen3-norm-1000",
    osworldVerified: "77.0% OSWorld-Verified",
    screenspotPro: "64.5% (2-Pass RoI)",
    vramBf16Gb: 54,
    vramFp8Gb: 28.5,
    hardwareFit: "1× H100 80GB (BF16/FP8) / 1× A100 80GB",
    license: "Apache-2.0",
    servingEngine: "vLLM >= 0.11 / SGLang RadixAttention",
    strengths: "Open-weight OSWorld-Verified leader at 27B scale with native multi-turn GUI tool schemas.",
    pitfalls: "Uses factor=32 [0,1000] grid; factor=28 wrapper drift clips bottom-right tray icons.",
  },
  {
    id: "minimax-m3",
    name: "MiniMax-M3",
    org: "MiniMax",
    hfRepo: "MiniMaxAI/MiniMax-M3",
    paramsB: 45,
    activeParamsB: 10,
    paradigm: "MoE Vision + GUI Action Agent",
    backbone: "Sparse MoE Multimodal Transformer",
    patchFactor: 28,
    dialect: "qwen25-smart-px",
    osworldVerified: "75.2% OSWorld-Verified",
    screenspotPro: "62.1%",
    vramBf16Gb: 90,
    vramFp8Gb: 47,
    hardwareFit: "1× H200 / 2× H100 80GB (FP8)",
    license: "Modified MIT",
    servingEngine: "SGLang / vLLM",
    strengths: "High OSWorld long-horizon reasoning reliability with sparse active MoE decode.",
    pitfalls: "Requires host VPI taint guard when parsing untrusted PDF/email panes.",
  },
  {
    id: "holo4-27b",
    name: "Holo4-27B",
    org: "H Company",
    hfRepo: "Hcompany/Holo4-27B",
    paramsB: 27,
    activeParamsB: 27,
    paradigm: "Grounding + Action Planning Specialist",
    backbone: "Vision-Language 27B",
    patchFactor: 28,
    dialect: "holo-norm-01",
    osworldVerified: "61.7% Partial OSWorld 2.0",
    screenspotPro: "63.8%",
    vramBf16Gb: 54,
    vramFp8Gb: 28,
    hardwareFit: "1× H100 80GB (BF16/FP8)",
    license: "Apache-2.0",
    servingEngine: "vLLM / SGLang",
    strengths: "Strong zero-shot cross-app grounding and UI-VQA when wrapped in [0.0000, 1.0000] GBNF grammar.",
    pitfalls: "2-decimal float truncation causes 38.4px quantization jumps on 4K displays.",
  },
  {
    id: "nemotron-3-nano-omni",
    name: "Nemotron 3 Nano Omni 30B-A3B",
    org: "NVIDIA",
    hfRepo: "nvidia/Nemotron-3-Nano-Omni-30B-A3B",
    paramsB: 30,
    activeParamsB: 3,
    paradigm: "Hybrid Mamba-2 + Transformer CUA",
    backbone: "Nemotron-H Hybrid SSM/Attention",
    patchFactor: 32,
    dialect: "qwen3-norm-1000",
    osworldVerified: "47.4% OSWorld",
    screenspotPro: "56.2%",
    vramBf16Gb: 60,
    vramFp8Gb: 31,
    hardwareFit: "1× H100 80GB / L40S FP8",
    license: "NVIDIA Open Model",
    servingEngine: "vLLM / TensorRT-LLM",
    strengths: "Sub-quadratic Mamba-2 recurrent state cuts long-horizon KV cache growth dramatically across 100+ step trajectories.",
    pitfalls: "Hybrid SSM/KV cache eviction requires aligned epoch checkpoints to avoid state reset.",
  },
  {
    id: "opencua-72b",
    name: "OpenCUA-72B",
    org: "XLANG Lab (HKU)",
    hfRepo: "xlangai/OpenCUA-72B",
    paramsB: 72,
    activeParamsB: 72,
    paradigm: "End-to-End Native CUA",
    backbone: "Qwen2.5-VL-72B",
    patchFactor: 28,
    dialect: "opencua-pyautogui",
    osworldVerified: "45.0% (48.9% w/ test-time reflection)",
    screenspotPro: "60.8%",
    vramBf16Gb: 144,
    vramFp8Gb: 74,
    hardwareFit: "2× H100 80GB (FP8) / 4× A100 (BF16)",
    license: "Apache-2.0 / Qwen",
    servingEngine: "vLLM / SGLang",
    strengths: "Fully open weights + AgentNet dataset + reflective Long-CoT action traces.",
    pitfalls: "Emits PyAutoGUI Python code — must be constrained via DeskSeam RCE-proof GBNF.",
  },
  {
    id: "opencua-32b",
    name: "OpenCUA-32B",
    org: "XLANG Lab (HKU)",
    hfRepo: "xlangai/OpenCUA-32B",
    paramsB: 32,
    activeParamsB: 32,
    paradigm: "End-to-End Native CUA",
    backbone: "Qwen2.5-VL-32B",
    patchFactor: 28,
    dialect: "opencua-pyautogui",
    osworldVerified: "34.8%",
    screenspotPro: "55.4%",
    vramBf16Gb: 64,
    vramFp8Gb: 34,
    hardwareFit: "1× H100 80GB (FP8/BF16)",
    license: "Apache-2.0 / Qwen",
    servingEngine: "vLLM / SGLang",
    strengths: "Balanced single-H100 open CUA accuracy and step latency (~0.9–1.5s/step).",
    pitfalls: "Shares Qwen2.5-VL factor=28 smart_resize sensitivity on mixed DPI captures.",
  },
  {
    id: "opencua-7b",
    name: "OpenCUA-7B",
    org: "XLANG Lab (HKU)",
    hfRepo: "xlangai/OpenCUA-7B",
    paramsB: 7,
    activeParamsB: 7,
    paradigm: "End-to-End Native CUA",
    backbone: "Qwen2.5-VL-7B",
    patchFactor: 28,
    dialect: "opencua-pyautogui",
    osworldVerified: "24.3%",
    screenspotPro: "46.8%",
    vramBf16Gb: 14.5,
    vramFp8Gb: 8,
    hardwareFit: "1× RTX 4090 / L40S 24GB",
    license: "Apache-2.0 / Qwen",
    servingEngine: "vLLM / SGLang / Ollama",
    strengths: "Low-latency local 24GB workstation execution (~0.35s/step) with strong GUI syntax priors.",
    pitfalls: "Higher click-loop drift past ~15 steps without step-delta detector.",
  },
  {
    id: "ui-tars-1.5-7b",
    name: "UI-TARS-1.5-7B",
    org: "ByteDance Seed",
    hfRepo: "ByteDance-Seed/UI-TARS-1.5-7B",
    paramsB: 7,
    activeParamsB: 7,
    paradigm: "End-to-End RL CUA",
    backbone: "Qwen2.5-VL-7B (RL Thought-before-Action)",
    patchFactor: 28,
    dialect: "ui-tars-1.5",
    osworldVerified: "27.5%",
    screenspotPro: "42.0%+",
    vramBf16Gb: 14.5,
    vramFp8Gb: 8,
    hardwareFit: "1× RTX 4090 / L4 24GB",
    license: "Apache-2.0",
    servingEngine: "vLLM / SGLang",
    strengths: "Pinnable Apache-2.0 RL checkpoint with native Thought-before-Action.",
    pitfalls: "Changed coordinate space from 1.0 ([0,1000]) to 1.5 smart_resize pixels.",
  },
  {
    id: "qwen3-vl-8b",
    name: "Qwen3-VL-8B-Instruct",
    org: "Alibaba Qwen",
    hfRepo: "Qwen/Qwen3-VL-8B-Instruct",
    paramsB: 8,
    activeParamsB: 8,
    paradigm: "General VLM + Native GUI Tool Calls",
    backbone: "Qwen3-VL (Patch-16 ViT + DeepStack)",
    patchFactor: 32,
    dialect: "qwen3-norm-1000",
    osworldVerified: "Native tool-call grounding + GUI agent",
    screenspotPro: "Strong edge grounding (2-pass RoI zoom)",
    vramBf16Gb: 17,
    vramFp8Gb: 9.5,
    hardwareFit: "1× RTX 4090 / L40S 24GB",
    license: "Apache-2.0",
    servingEngine: "vLLM / SGLang / Ollama",
    strengths: "23.4% fewer visual tokens per frame vs factor=28 + native [0,1000] tool calls.",
    pitfalls: "Requires IEEE-754 half-to-even rounding on 720p (704 vs 736) to match HF processor.",
  },
  {
    id: "qwen3-vl-30b-moe",
    name: "Qwen3-VL-30B-A3B-Instruct",
    org: "Alibaba Qwen",
    hfRepo: "Qwen/Qwen3-VL-30B-A3B-Instruct",
    paramsB: 30,
    activeParamsB: 3,
    paradigm: "Sparse MoE Native GUI + Planner",
    backbone: "Qwen3-VL MoE (3B Active)",
    patchFactor: 32,
    dialect: "qwen3-norm-1000",
    osworldVerified: "High-throughput MoE planner + grounder",
    screenspotPro: "High-res native 2-pass RoI",
    vramBf16Gb: 61,
    vramFp8Gb: 32,
    hardwareFit: "1× H100 80GB / 2× 24GB FP8",
    license: "Apache-2.0",
    servingEngine: "vLLM / SGLang",
    strengths: "30B MoE knowledge with 3B-class decode FLOPs for fast GRPO rollouts.",
    pitfalls: "Requires full MoE weight VRAM residency despite 3B active parameters.",
  },
  {
    id: "qwen2.5-vl-7b",
    name: "Qwen2.5-VL-7B-Instruct",
    org: "Alibaba Qwen",
    hfRepo: "Qwen/Qwen2.5-VL-7B-Instruct",
    paramsB: 7,
    activeParamsB: 7,
    paradigm: "GRPO Grounding Base Model",
    backbone: "Qwen2.5-VL (Patch-14 M-RoPE)",
    patchFactor: 28,
    dialect: "qwen25-smart-px",
    osworldVerified: "Base prior (pairs w/ GUI-G2 GRPO)",
    screenspotPro: "29% base → 52%+ after GUI-G2 GRPO",
    vramBf16Gb: 15,
    vramFp8Gb: 8.5,
    hardwareFit: "1× RTX 4090 / 4× H100 for GRPO",
    license: "Apache-2.0",
    servingEngine: "vLLM / SGLang / verl",
    strengths: "Standard open base for GUI-G2 2D Gaussian GRPO & VPI contrastive training.",
    pitfalls: "Freeze or use 10× lower LR on ViT during SFT/GRPO to protect M-RoPE.",
  },
  {
    id: "holo1.5-7b",
    name: "Holo1.5-7B",
    org: "H Company",
    hfRepo: "Hcompany/Holo1.5-7B",
    paramsB: 7,
    activeParamsB: 7,
    paradigm: "Dedicated UI Localization Specialist",
    backbone: "Qwen2.5-VL-7B (Localization + UI-VQA)",
    patchFactor: 28,
    dialect: "holo-norm-01",
    osworldVerified: "Grounding specialist (pairs w/ planner)",
    screenspotPro: "Top open 7B localization specialist",
    vramBf16Gb: 14.5,
    vramFp8Gb: 8,
    hardwareFit: "1× RTX 4090 / L40S 24GB",
    license: "Apache-2.0",
    servingEngine: "vLLM / SGLang",
    strengths: "Apache-2.0 7B grounding checkpoint pairing cleanly with Agent S4 planners.",
    pitfalls: "Enforce >=4 decimal places on [0,1] output via DeskSeam GBNF.",
  },
  {
    id: "agent-s4-modular",
    name: "Agent S4 Modular Stack",
    org: "Simular Research",
    hfRepo: "simular-ai/Agent-S",
    paramsB: 27,
    activeParamsB: 7,
    paradigm: "Evolving Agent Interfaces + Planner + Grounder",
    backbone: "Open 27B Planner + 7B GRPO Grounder + CLI",
    patchFactor: 32,
    dialect: "agent-s",
    osworldVerified: "Lifts 27B 5.6% → 21.3% binary (46.9% partial) OSWorld 2.0",
    screenspotPro: "+10–20% via 2-pass Coarse-to-Fine RoI zoom",
    vramBf16Gb: 54,
    vramFp8Gb: 28,
    hardwareFit: "1× H100 Planner + 24GB Grounder",
    license: "Apache-2.0",
    servingEngine: "vLLM + DeskSeam Sandbox",
    strengths: "Dynamic tool synthesis + GUI/CLI hybrid actuation outperforms heavier closed models on 500-step OSWorld 2.0 ($1.10/task).",
    pitfalls: "Bash escape hatch requires strict 2D IFC screen-taint isolation.",
  },
];

export function getModelProfile(id) {
  return OPEN_CUA_MODELS.find((m) => m.id === id) || OPEN_CUA_MODELS[0];
}

const KV_KB_PER_TOKEN = {
  7: 56,
  8: 64,
  27: 144,
  30: 112,
  32: 160,
  45: 180,
  72: 320,
};

export function estimateVisualTokens({
  width = 1920,
  height = 1080,
  factor = 28,
  turns = 30,
  keepFrames = 2,
  epochStride = 4,
  strategy = "pyramid-zoom",
  zoomCropPx = 512,
  modelSizeB = 7,
} = {}) {
  const f = factor === 32 ? 32 : 28;
  const maxNative = Math.max(1280 * f * f, Number(width) * Number(height));
  const fullFrame = smartResize({
    width,
    height,
    factor: f,
    maxPixels: Math.min(maxNative, width >= 3840 ? 2560 * f * f : maxNative),
  });
  const lowFrame = smartResize({
    width,
    height,
    factor: f,
    maxPixels: 450 * f * f,
  });
  const cropResized = smartResize({
    width: zoomCropPx,
    height: zoomCropPx,
    factor: f,
    maxPixels: zoomCropPx * zoomCropPx,
  });

  const tCount = Math.max(1, Number(turns) || 30);
  const kFrames = Math.max(1, Math.min(10, Number(keepFrames) || 2));
  const textPerTurn = 95;

  const naiveTotalTokens = tCount * (fullFrame.tokens + textPerTurn);

  let compressedTotalTokens = 0;
  let lastStepTokens = 0;
  let description = "";

  if (strategy === "raw") {
    compressedTotalTokens = naiveTotalTokens;
    lastStepTokens = tCount * (fullFrame.tokens + textPerTurn);
    description = "Unbounded full-resolution history (severe KV-cache explosion & stale-frame bleed).";
  } else if (strategy === "sliding") {
    lastStepTokens = kFrames * fullFrame.tokens + tCount * textPerTurn;
    compressedTotalTokens = lastStepTokens;
    description = `Sliding window retaining last ${kFrames} full-res frames + full textual trajectory.`;
  } else if (strategy === "pyramid") {
    const olderFrames = Math.max(0, kFrames - 1);
    lastStepTokens = fullFrame.tokens + olderFrames * lowFrame.tokens + tCount * textPerTurn;
    compressedTotalTokens = lastStepTokens;
    description = `Asymmetric resolution pyramid: 1 crisp frame t + ${olderFrames} low-res prior frame(s) + text history.`;
  } else {
    const olderFrames = Math.max(0, kFrames - 1);
    lastStepTokens = fullFrame.tokens + olderFrames * lowFrame.tokens + cropResized.tokens + tCount * textPerTurn;
    compressedTotalTokens = lastStepTokens;
    description = `Asymmetric pyramid + ${zoomCropPx}px 2-pass RoI zoom crop + epoch=${epochStride} block-aligned KV eviction (preserves vLLM/SGLang RadixAttention prefix).`;
  }

  const kbPerTok = KV_KB_PER_TOKEN[modelSizeB] || Math.round((modelSizeB / 7) * 56);
  const naiveKvGb = Number(((naiveTotalTokens * kbPerTok) / (1024 * 1024)).toFixed(2));
  const compressedKvGb = Number(((compressedTotalTokens * kbPerTok) / (1024 * 1024)).toFixed(2));
  const reductionPct = Math.max(
    0,
    Math.round(((naiveTotalTokens - compressedTotalTokens) / Math.max(1, naiveTotalTokens)) * 1000) / 10
  );

  const prefixSim = simulatePrefixCache({
    turns: tCount,
    epochStride,
    fullTokens: fullFrame.tokens,
    lowTokens: lowFrame.tokens,
    textPerTurn,
    keepFrames: kFrames,
  });

  return {
    factor: f,
    tokensPerFullFrame: fullFrame.tokens,
    tokensPerLowFrame: lowFrame.tokens,
    tokensPerZoomCrop: cropResized.tokens,
    resizedDimensions: `${fullFrame.width}×${fullFrame.height}`,
    naiveTotalTokens,
    compressedTotalTokens,
    naiveKvGb,
    compressedKvGb,
    reductionPct,
    prefixCache: prefixSim,
    prefixCacheWarning:
      strategy === "sliding"
        ? `Per-turn sliding eviction collapses RadixAttention prefix cache to ${prefixSim.slidingOverallHitPct}% after turn ${kFrames}. Switch to block-aligned epoch eviction (E=${epochStride}) for ${prefixSim.epochOverallHitPct}% reuse.`
        : strategy === "raw"
        ? "Attending across 15+ near-identical screenshots spikes latency 5–10× and leaks attention onto closed menus."
        : `Static prompt + epoch E=${epochStride} block-aligned checkpoints sustain ${prefixSim.epochOverallHitPct}% RadixAttention prefix hit rate (vs ${prefixSim.slidingOverallHitPct}% sliding).`,
    description,
  };
}
