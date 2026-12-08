export {
  computeRoiCrop,
  internvlDynamicTiles,
  mapFineToFull,
  quantizationErrorBound,
  roundHalfToEven,
  smartResize,
  solveAffineCalibration,
  unpadLetterbox,
} from "./geometry.js";
export {
  findMonitorAtPoint,
  isPointInTopology,
  normalizeTopology,
  virtualDesktopBounds,
} from "./topology.js";
export {
  DIALECT_COORD_SPECS,
  computeCoordinateDrift,
  fromCanonicalCoords,
  generateFiducialCalibrationPlan,
  scaleSceneToResolution,
  toCanonicalCoords,
} from "./coords.js";
export {
  findRgiFlagSpans,
  findRgiZwjSpans,
  inspectUnicodeSecurity,
} from "./unicode.js";
export {
  CONF_LEVELS,
  CONF_NAMES,
  INTEG_LEVELS,
  INTEG_NAMES,
  ROLE_NETWORK_SINK,
  UGC_SURFACE_KINDS,
  canonicalizeOrigin,
  createIfcLabel,
  extractUrlFragment,
  hostMatchesAllowlist,
  isDeclassified,
  isNetworkSinkRole,
  joinIfcLabels,
  surfaceTrustToIfcLabel,
} from "./ifc.js";
export {
  MIN_VAULT_SCRUB_LENGTH,
  detectRawSecrets,
  detectSecretsInIr,
  evaluateSecretBroker,
  exactVaultScrub,
  pointInBbox,
} from "./broker.js";
export {
  bindConsent,
  buildVerifiableActionCard,
  evaluateApprovalFatigue,
  hashBbox,
  verifyBeforeActuate,
} from "./consent.js";
export {
  DEFAULT_POLICY,
  computeClickStreakFromLedger,
  decodeInvisibleUnicode,
  evaluateAction,
  findWindowAtPoint,
} from "./firewall.js";
export {
  SOVEREIGN_DEFAULT_POLICY_PACK,
  evaluatePolicyPack,
} from "./policy-engine.js";
export {
  analyzePerceptionFusion,
  createLangGraphInterruptGate,
  emitProviderAction,
  parseProviderAction,
} from "./adapters.js";
export {
  bytesToHex,
  canonicalCborHex,
  encodeCanonicalCbor,
} from "./cbor.js";
export {
  hammingDistance64,
  optimalEpochStride,
  simulatePrefixCache,
} from "./context.js";
export {
  buildActionIrGbnf,
  buildInferenceRequest,
  buildPyAutoGuiSafeGbnf,
  integerRangeToGbnf,
} from "./grammar.js";
export {
  ACTION_IR_SCHEMA,
  CUATRACE_SCHEMA,
  POLICY_SCHEMA,
  validateActionIr,
  validateLedgerSchema,
  validatePolicy,
} from "./schemas.js";
export { SUPPORTED_DIALECTS, emitDialect, normalizeStructuredActionIr, parseDialect } from "./dialects.js";
export {
  computeBhattacharyyaCoverageReward,
  computeGaussianPointReward,
  computeGroundingReward,
  computeGroupAdvantages,
  computePusMetric,
  computeVpiReward,
  demonstrateCancellationBug,
  sampleRewardCurve,
  tinyIconDifficultyWeight,
} from "./grpo.js";
export {
  appendLedgerStep,
  appendTombstone,
  buildCheckpointEnvelope,
  canonicalJson,
  commitSaltedField,
  computeMerkleRoot,
  createLedger,
  diffTraces,
  exportGrpoJsonl,
  redactSecrets,
  sha256BytesHex,
  sha256Hex,
  toMarkdown,
  toSarif,
  verifyFieldReveal,
  verifyLedger,
} from "./ledger.js";
export { OPEN_CUA_MODELS, estimateVisualTokens, getModelProfile } from "./models.js";
export { DESKTOP_SCENARIOS, GRPO_PRESETS } from "./presets.js";
export { CUA_SECBENCH_CASES, KNOWN_LIMITATIONS, runSecBench, wilsonCi95 } from "./secbench.js";
export { generateSandboxBundle } from "./sandbox.js";
