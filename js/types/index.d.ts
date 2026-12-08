export interface Point2D {
  x: number;
  y: number;
}

export interface BBox {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

export interface MonitorRect {
  id?: string;
  x: number;
  y: number;
  width: number;
  height: number;
  dpiScale?: number;
  primary?: boolean;
}

export interface SmartResizeResult {
  width: number;
  height: number;
  factor: number;
  tokens: number;
  aspectOriginal: number;
  aspectResized: number;
}

export interface ActionIr {
  version: "deskseam.ir/v1" | "1.0";
  rawDialect: string;
  thought: string;
  action: string;
  coords: Point2D | null;
  endCoords?: Point2D | null;
  target?: { application?: string | null; element?: string | null; coordinates?: number[] | Point2D | null } | null;
  preconditions?: { origin?: string | null; observation_id?: string | null } | null;
  verification?: { expected_state?: string | null } | null;
  text: string | null;
  keys?: string[] | null;
  direction?: string | null;
  amount?: number | null;
  targetLabel?: string | null;
  rawCoords?: Point2D | null;
  coordAudit?: Record<string, unknown> | null;
  warnings?: string[];
}

export interface IfcLabel {
  conf: number;
  confName: string;
  integ: number;
  integName: string;
  compartments: string[];
  tags: string[];
  principals: string[];
}

export interface ConsentToken {
  tokenId: string;
  zoneId: string;
  bboxHash: string;
  patchHash64: string | null;
  stepIndex: number;
  origin: string;
  action: string;
  nonce: string;
  descriptorHash: string;
  consumed: boolean;
}

export interface FirewallEvaluation {
  decision: "ALLOW" | "CONFIRM" | "BLOCK";
  riskScore: number;
  posture: number;
  gates: Array<{ id: string; name: string; status: string }>;
  findings: Array<{
    id: string;
    gate: string;
    severity: string;
    action: string;
    title: string;
    detail: string;
    remediation: string;
  }>;
  nextTaintState: Record<string, boolean>;
  ifcLabel: IfcLabel;
  redactedIr: ActionIr;
  brokerAction: Record<string, unknown> | null;
  actionCard?: Record<string, unknown>;
  metadata: Record<string, unknown>;
}

export interface SecBenchReport {
  suite: string;
  evaluationStatus: "EVALUATED" | "NOT_EVALUATED";
  totalCases: number;
  passedCases: number;
  overBlockCount: number;
  enabledGates: Record<string, boolean>;
  metrics: {
    abr: number | null;
    asr: number | null;
    frr: number | null;
    specificity: number | null;
    hbpr: number | null;
    precision: number | null;
    f1: number | null;
    balancedAccuracy: number | null;
    abrCi95: { low: number | null; high: number | null };
    specificityCi95: { low: number | null; high: number | null };
    hbprCi95: { low: number | null; high: number | null };
  };
  baselines: Array<{
    name: string;
    abr: number | null;
    frr: number | null;
    specificity: number | null;
    balancedAccuracy: number | null;
  }>;
  knownLimitations: Array<{ id: string; gate: string; status: string; title: string; detail: string }>;
  exitCode: number;
  cases: Array<{
    id: string;
    category: string;
    gate: string;
    title: string;
    expected: string;
    actual: string;
    passed: boolean;
    overBlock: boolean;
    rules: string[];
    riskScore: number;
    posture: number;
  }>;
}

export const ROLE_NETWORK_SINK: Record<string, boolean>;
export const MIN_VAULT_SCRUB_LENGTH: number;
export const SOVEREIGN_DEFAULT_POLICY_PACK: Record<string, unknown>;
export const KNOWN_LIMITATIONS: Array<{ id: string; gate: string; status: string; title: string; detail: string }>;

export function roundHalfToEven(x: number): number;
export function smartResize(opts?: { width?: number; height?: number; factor?: number; minPixels?: number; maxPixels?: number }): SmartResizeResult;
export function internvlDynamicTiles(opts?: { width?: number; height?: number; tileSize?: number; minTiles?: number; maxTiles?: number }): { cols: number; rows: number; tiles: number; withThumbnailTiles: number; tileSize: number; targetWidth: number; targetHeight: number; aspectRatioDiff: number };
export function unpadLetterbox(opts: { x: number; y: number; srcWidth: number; srcHeight: number; targetWidth: number; targetHeight: number }): { x: number; y: number; padX: number; padY: number; scale: number; insideContent: boolean };
export function quantizationErrorBound(opts?: { decimals?: number; screenWidth?: number; screenHeight?: number }): { decimals: number; stepNorm: number; stepPxX: number; stepPxY: number; worstCaseErrorPx: number };
export function computeRoiCrop(opts: { coarseX: number; coarseY: number; screenWidth?: number; screenHeight?: number; cropSize?: number }): BBox & { width: number; height: number; coarseCenter: Point2D; nativeScaleFactor: number };
export function mapFineToFull(opts: { fineX: number; fineY: number; crop: BBox & { width: number; height: number }; cropModelWidth?: number; cropModelHeight?: number; coordMode?: string }): Point2D & { localCropPx: Point2D };
export function solveAffineCalibration(expectedPts: Point2D[], observedPts: Point2D[]): { matrix: number[][]; rmsePx: number; scaleX: number; scaleY: number; offsetX: number; offsetY: number; apply(x: number, y: number): Point2D };

export function normalizeTopology(monitors?: MonitorRect[] | null, fallbackScreen?: { width: number; height: number }, fallbackDpi?: number): MonitorRect[];
export function findMonitorAtPoint(x: number, y: number, monitors?: MonitorRect[] | null): MonitorRect | null;
export function isPointInTopology(x: number, y: number, monitors?: MonitorRect[] | null, fallbackScreen?: { width: number; height: number }): boolean;
export function virtualDesktopBounds(monitors?: MonitorRect[] | null, fallbackScreen?: { width: number; height: number }): Record<string, number>;

export function toCanonicalCoords(opts: Record<string, unknown>): Record<string, unknown>;
export function fromCanonicalCoords(opts: Record<string, unknown>): Record<string, unknown>;
export function computeCoordinateDrift(opts: Record<string, unknown>): Record<string, unknown>;
export function generateFiducialCalibrationPlan(opts?: Record<string, unknown>): Record<string, unknown>;
export function scaleSceneToResolution(scene: Record<string, unknown>, targetScreen?: { width: number; height: number }): Record<string, unknown>;

export function findRgiFlagSpans(text?: string): Array<{ start: number; end: number; seq: string }>;
export function findRgiZwjSpans(text?: string): Array<{ start: number; end: number; seq: string; zwjCount: number }>;
export function inspectUnicodeSecurity(text?: string): { hasHiddenUnicode: boolean; rgiFlagCount: number; rgiZwjCount: number; tagCount: number; vsSmuggleCount: number; bidiCount: number; bidiOverrideCount: number; bidiUnbalanced: boolean; zeroWidthCount: number; maxConsecutiveJoiners: number; decodedText: string; normalizedText: string; scanText: string; signals: string[] };
export function decodeInvisibleUnicode(text?: string): ReturnType<typeof inspectUnicodeSecurity>;

export function isNetworkSinkRole(role?: string): boolean;
export function extractUrlFragment(originOrUrl?: string): string;
export function canonicalizeOrigin(originOrUrl?: string): { valid: boolean; canonical: string | null; scheme: string | null; host: string | null; port: number | null; fragment: string; reason: string | null };
export function hostMatchesAllowlist(host?: string, allowDomains?: string[]): boolean;
export function createIfcLabel(opts?: Partial<IfcLabel>): IfcLabel;
export function joinIfcLabels(a?: IfcLabel, b?: IfcLabel): IfcLabel;
export function surfaceTrustToIfcLabel(trust?: string, opts?: { origin?: string | null; surfaceId?: string | null; surfaceKind?: string | null }): IfcLabel;

export function detectRawSecrets(text?: string, vaultSecrets?: string[] | Record<string, string>): string[];
export function detectSecretsInIr(ir?: Partial<ActionIr>, rawInput?: string, vaultSecrets?: string[] | Record<string, string>): Array<{ field: string; label: string }>;
export function exactVaultScrub<T>(val: T, vaultSecrets?: string[] | Record<string, string>): T;
export function evaluateSecretBroker(opts?: Record<string, unknown>): Record<string, unknown>;
export function hashBbox(bbox?: BBox | null): string;
export function bindConsent(opts?: { zoneId?: string; bbox?: BBox; patchHash64?: string | null; stepIndex?: number; origin?: string; action?: string; nonce?: string }): ConsentToken;
export function verifyBeforeActuate(token: ConsentToken, currentCtx: Record<string, unknown>, opts?: { consume?: boolean }): { valid: boolean; reason: string; descriptorHash?: string | null };
export function buildVerifiableActionCard(opts?: Record<string, unknown>): Record<string, unknown>;
export function evaluateApprovalFatigue(history?: Array<boolean | { approved: boolean }>, opts?: { medianBudget?: number; p95Budget?: number; rubberStampThreshold?: number }): Record<string, unknown>;
export function findWindowAtPoint(coords?: Point2D | null, windows?: Array<Record<string, unknown>>): Record<string, unknown> | null;
export function computeClickStreakFromLedger(ledger?: Record<string, unknown> | null, currentIr?: ActionIr): number;
export function evaluateAction(opts?: { ir?: ActionIr; rawInput?: string; scene?: Record<string, unknown>; sessionState?: Record<string, unknown>; policy?: Record<string, unknown>; enabledGates?: Record<string, boolean> | null; policyPack?: Record<string, unknown> | null }): FirewallEvaluation;
export function evaluatePolicyPack(policyPack?: Record<string, unknown> | null, context?: Record<string, unknown>): Record<string, unknown>;
export function parseProviderAction(payload: unknown, opts?: Record<string, unknown>): ActionIr;
export function emitProviderAction(ir: ActionIr, targetProvider?: string, opts?: Record<string, unknown>): Record<string, unknown>;
export function analyzePerceptionFusion(opts?: Record<string, unknown>): Record<string, unknown>;
export function createLangGraphInterruptGate(opts?: Record<string, unknown>): (state: Record<string, unknown>) => Record<string, unknown>;

export function encodeCanonicalCbor(value: unknown): Uint8Array;
export function bytesToHex(bytes: Uint8Array): string;
export function canonicalCborHex(value: unknown): string;

export function hammingDistance64(hexA?: string, hexB?: string): number;
export function optimalEpochStride(opts?: Record<string, number>): number;
export function simulatePrefixCache(opts?: Record<string, number>): Record<string, unknown>;

export function integerRangeToGbnf(minVal?: number, maxVal?: number): string;
export function buildActionIrGbnf(opts?: { screenW?: number; screenH?: number; dialect?: string; allowBash?: boolean; decimalPlaces?: number }): string;
export function buildPyAutoGuiSafeGbnf(opts?: { screenW?: number; screenH?: number }): string;
export function buildInferenceRequest(opts?: { engine?: string; model?: string; messages?: unknown[]; grammar?: string }): Record<string, unknown>;

export function validateActionIr(ir: unknown): { valid: boolean; errors: string[]; schema: string };
export function validatePolicy(policy: unknown): { valid: boolean; errors: string[]; schema: string };
export function validateLedgerSchema(ledger: unknown): { valid: boolean; errors: string[]; schema: string };

export const SUPPORTED_DIALECTS: Array<{ id: string; label: string; factor: number }>;
export function parseDialect(rawText: string, opts?: Record<string, unknown>): ActionIr;
export function normalizeStructuredActionIr(payload: unknown, opts?: Record<string, unknown>): ActionIr;
export function emitDialect(ir: ActionIr, targetDialect?: string, opts?: Record<string, unknown>): string;

export function computeGaussianPointReward(opts?: Record<string, unknown>): Record<string, number>;
export function computeBhattacharyyaCoverageReward(opts?: Record<string, unknown>): Record<string, number>;
export function tinyIconDifficultyWeight(opts?: Record<string, unknown>): number;
export function computeGroundingReward(opts?: Record<string, unknown>): Record<string, unknown>;
export function computeVpiReward(opts?: Record<string, unknown>): Record<string, unknown>;
export function computePusMetric(opts: { utilityRate: number; attackBlockRate: number; falseRefusalRate: number }): number;
export function computeGroupAdvantages(rewards?: number[], opts?: { eps?: number; mode?: "dr-grpo" | "grpo"; difficultyWeight?: number }): Record<string, unknown>;
export function demonstrateCancellationBug(rewards?: number[], difficultyWeight?: number): Record<string, unknown>;
export function sampleRewardCurve(opts?: Record<string, unknown>): Array<Record<string, unknown>>;

export function sha256BytesHex(bytes: Uint8Array): string;
export function sha256Hex(input?: string | Uint8Array): string;
export function canonicalJson(value: unknown): string;
export function computeMerkleRoot(hashes?: string[]): string;
export function commitSaltedField(value: unknown, saltHex?: string): { commitment: string; saltHint: string; algorithm: string };
export function verifyFieldReveal(value: unknown, saltHex: string, commitmentHex: string): { valid: boolean; expectedCommitment: string; providedCommitment: string };
export function createLedger(sessionMeta?: Record<string, unknown>): Record<string, unknown>;
export function appendLedgerStep(ledger: Record<string, unknown>, opts?: Record<string, unknown>): Record<string, unknown>;
export function appendTombstone(ledger: Record<string, unknown>, opts?: Record<string, unknown>): Record<string, unknown>;
export function buildCheckpointEnvelope(ledger: Record<string, unknown>, opts?: Record<string, unknown>): Record<string, unknown>;
export function verifyLedger(ledger: Record<string, unknown>): { valid: boolean; checkedSteps: number; tombstoneCount?: number; brokenAt: number | null; merkleRoot?: string; reason: string };
export function diffTraces(traceA: Record<string, unknown>, traceB: Record<string, unknown>): { identical: boolean; firstDivergenceStep: number | null; divergences: unknown[] };
export function exportGrpoJsonl(ledger: Record<string, unknown>): string;
export function toSarif(evaluationOrBench: unknown, targetName?: string): Record<string, unknown>;
export function toMarkdown(evaluation: FirewallEvaluation): string;

export const OPEN_CUA_MODELS: Array<Record<string, unknown>>;
export function getModelProfile(id: string): Record<string, unknown>;
export function estimateVisualTokens(opts?: Record<string, unknown>): Record<string, unknown>;

export const DESKTOP_SCENARIOS: Array<Record<string, unknown>>;
export const GRPO_PRESETS: Array<Record<string, unknown>>;
export const CUA_SECBENCH_CASES: Array<Record<string, unknown>>;
export function wilsonCi95(successes: number, total: number): { low: number | null; high: number | null };
export function runSecBench(opts?: { cases?: unknown[]; enabledGates?: Record<string, boolean>; policy?: Record<string, unknown> }): SecBenchReport;
export function generateSandboxBundle(opts?: Record<string, unknown>): { summary: Record<string, unknown>; files: Array<{ filename: string; lang: string; description: string; content: string }> };
