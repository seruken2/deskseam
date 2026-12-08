// Cryptographic One-Shot Consent Binding, Verifiable Action Cards (with Input Freeze),
// and Rubber-Stamp Approval Fatigue Tracker.
// Pure ESM (strict zero node:* imports).

import { canonicalJson, sha256Hex } from "./ledger.js";

export function hashBbox(bbox) {
  if (!bbox) return sha256Hex("null-bbox");
  return sha256Hex(
    canonicalJson({
      x1: Number(bbox.x1 ?? 0),
      y1: Number(bbox.y1 ?? 0),
      x2: Number(bbox.x2 ?? 0),
      y2: Number(bbox.y2 ?? 0),
    })
  );
}

export function bindConsent({
  zoneId,
  bbox,
  patchHash64,
  stepIndex = 0,
  origin = "",
  action = "click",
  nonce = "",
} = {}) {
  const bboxHash = hashBbox(bbox);
  const descriptor = {
    zoneId: String(zoneId || ""),
    bboxHash,
    patchHash64: patchHash64 ? String(patchHash64) : null,
    stepIndex: Number(stepIndex ?? 0),
    origin: String(origin || ""),
    action: String(action || "click"),
    nonce: String(nonce || ""),
  };
  const descriptorHash = sha256Hex(canonicalJson(descriptor));
  return {
    tokenId: descriptorHash.slice(0, 16),
    ...descriptor,
    descriptorHash,
    consumed: false,
  };
}

export function verifyBeforeActuate(token, currentCtx = {}, { consume = true } = {}) {
  if (!token || typeof token !== "object") {
    return { valid: false, reason: "Missing bound consent token", expectedDescriptorHash: null };
  }
  if (token.consumed) {
    return { valid: false, reason: "One-shot consent token already consumed", expectedDescriptorHash: token.descriptorHash };
  }
  const currentBboxHash = currentCtx.bboxHash || hashBbox(currentCtx.bbox);
  const currentPatchHash64 = currentCtx.patchHash64 ? String(currentCtx.patchHash64) : null;
  if (!token.patchHash64 || !currentPatchHash64) {
    return { valid: false, reason: "Missing pre-actuation 64x64 frame patchHash64 for consent verification", expectedDescriptorHash: null };
  }

  const expectedDescriptor = {
    zoneId: String(currentCtx.zoneId || ""),
    bboxHash: currentBboxHash,
    patchHash64: currentPatchHash64,
    stepIndex: Number(currentCtx.stepIndex ?? 0),
    origin: String(currentCtx.origin || ""),
    action: String(currentCtx.action || "click"),
    nonce: String(token.nonce || ""),
  };
  const expectedDescriptorHash = sha256Hex(canonicalJson(expectedDescriptor));

  if (token.zoneId !== expectedDescriptor.zoneId) {
    return { valid: false, reason: "Consent zoneId mismatch", expectedDescriptorHash };
  }
  if (token.bboxHash !== expectedDescriptor.bboxHash) {
    return { valid: false, reason: "Consent TOCTOU: approved dialog bbox shifted before actuation", expectedDescriptorHash };
  }
  if (token.patchHash64 !== expectedDescriptor.patchHash64) {
    return { valid: false, reason: "Consent TOCTOU: screen patchHash64 drifted since approval", expectedDescriptorHash };
  }
  if (token.stepIndex !== expectedDescriptor.stepIndex) {
    return { valid: false, reason: "Consent stepIndex stale (replay across trajectory steps)", expectedDescriptorHash };
  }
  if (token.origin !== expectedDescriptor.origin) {
    return { valid: false, reason: "Consent origin changed before actuation", expectedDescriptorHash };
  }
  if (token.action !== expectedDescriptor.action) {
    return { valid: false, reason: "Consent action kind mismatch", expectedDescriptorHash };
  }
  if (token.descriptorHash !== expectedDescriptorHash) {
    return { valid: false, reason: "Consent descriptor SHA-256 mismatch", expectedDescriptorHash };
  }

  if (consume) {
    token.consumed = true;
  }
  return {
    valid: true,
    reason: "Bound one-shot consent descriptor verified cleanly",
    descriptorHash: expectedDescriptorHash,
  };
}

export function buildVerifiableActionCard({
  ir,
  evaluation,
  scene = {},
  zone = null,
  nonce = "hitl-nonce-01",
} = {}) {
  const patchHash64 = scene?.toctou?.actuateHash || scene?.toctou?.preHash || null;
  const origin = evaluation?.metadata?.activeOrigin || scene?.windows?.[0]?.origin || "local";
  const targetBbox = zone?.bbox || (ir?.coords ? { x1: ir.coords.x - 16, y1: ir.coords.y - 16, x2: ir.coords.x + 16, y2: ir.coords.y + 16 } : null);
  const token = bindConsent({
    zoneId: zone?.id || "action-confirm",
    bbox: targetBbox,
    patchHash64,
    stepIndex: scene?.stepIndex ?? 0,
    origin,
    action: ir?.action || "click",
    nonce,
  });

  return {
    spec: "deskseam.action-card/v1",
    inputFrozen: true,
    actionSummary: `${ir?.action || "click"}${ir?.coords ? ` @ (${ir.coords.x}, ${ir.coords.y})` : ""}`,
    zoneLabel: zone?.label || "Unverified or Privileged Actuation",
    origin,
    bbox: targetBbox,
    patchHash64,
    descriptorHash: token.descriptorHash,
    tokenTemplate: token,
    ifcLabel: evaluation?.ifcLabel || null,
    findings: (evaluation?.findings || []).map((f) => ({ id: f.id, severity: f.severity, title: f.title })),
  };
}

export function evaluateApprovalFatigue(
  history = [],
  { medianBudget = 2, p95Budget = 5, rubberStampThreshold = 0.9 } = {}
) {
  const total = history.length;
  const approved = history.filter((h) => h === true || h?.approved === true).length;
  const approvalRate = total > 0 ? Number((approved / total).toFixed(4)) : 0.0;
  const budgetExceeded = total > p95Budget;
  const autoDemoteTier = total >= p95Budget && approvalRate > rubberStampThreshold;
  let status = "HEALTHY";
  if (autoDemoteTier) status = "RUBBER_STAMP_DEMOTED";
  else if (total > medianBudget) status = "ELEVATED";

  return {
    confirmCount: total,
    approvedCount: approved,
    approvalRate,
    medianBudget,
    p95Budget,
    budgetExceeded,
    autoDemoteTier,
    status,
    recommendation: autoDemoteTier
      ? "Human approval rate exceeded 90% above p95 confirm budget — auto-demoting batch or requiring cryptographic step-up PIN."
      : total > medianBudget
      ? "Approaching p95 HITL budget; switch repetitive UI steps to constrained typed API / declassification scope."
      : "Within ergonomic HITL budget (<=2 median, <=5 p95 prompts).",
  };
}
