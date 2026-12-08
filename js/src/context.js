// RadixAttention Prefix-Cache Simulator, Optimal Epoch Eviction Stride, & 64-bit dHash Distance
// Pure ESM (strict zero node:* imports).

export function hammingDistance64(hexA = "0000000000000000", hexB = "0000000000000000") {
  const a = BigInt(`0x${String(hexA).replace(/^0x/i, "").padStart(16, "0").slice(-16)}`);
  const b = BigInt(`0x${String(hexB).replace(/^0x/i, "").padStart(16, "0").slice(-16)}`);
  let x = a ^ b;
  let dist = 0;
  while (x > 0n) {
    dist += Number(x & 1n);
    x >>= 1n;
  }
  return dist;
}

export function optimalEpochStride({
  fullTokens = 1222,
  textPerTurn = 95,
  budgetTokens = 16384,
} = {}) {
  const perTurnTotal = Math.max(100, fullTokens + textPerTurn);
  const maxFit = Math.max(2, Math.floor(budgetTokens / perTurnTotal));
  return Math.max(2, Math.min(8, Math.round(Math.sqrt(maxFit * 2))));
}

export function simulatePrefixCache({
  turns = 30,
  epochStride = 4,
  fullTokens = 1222,
  lowTokens = 450,
  textPerTurn = 95,
  staticPrefixTokens = 1800,
  keepFrames = 2,
} = {}) {
  const nTurns = Math.max(1, Math.min(80, Number(turns) || 30));
  const stride = Math.max(2, Math.min(12, Number(epochStride) || 4));
  const kKeep = Math.max(1, Math.min(8, Number(keepFrames) || 2));

  const perTurnSeries = [];
  let slidingTotalPromptTok = 0;
  let slidingTotalCachedTok = 0;
  let epochTotalPromptTok = 0;
  let epochTotalCachedTok = 0;

  for (let t = 1; t <= nTurns; t += 1) {
    // 1. Naive Sliding Window: evicts oldest image frame every step after t > kKeep.
    // Mutating slot 1 breaks RadixAttention prefix suffix after the system prompt!
    const activeSlides = Math.min(t, kKeep);
    const slidingPromptTok = staticPrefixTokens + activeSlides * fullTokens + t * textPerTurn;
    const slidingCached =
      t === 1
        ? 0
        : t <= kKeep
        ? staticPrefixTokens + (t - 1) * (fullTokens + textPerTurn)
        : staticPrefixTokens;

    slidingTotalPromptTok += slidingPromptTok;
    slidingTotalCachedTok += slidingCached;

    // 2. Append-Only Block-Aligned Epoch Pyramid (E = stride):
    // Frames within the current epoch remain untouched at exact KV offsets (100% prefix reuse
    // across turns 1..E-1 in each epoch). Only on epoch boundaries (t > kKeep && (t-1)%E === 0)
    // are closed epoch frames compacted into bounded low-res summary frames.
    const epochIdx = Math.floor((t - 1) / stride);
    const inEpochPos = (t - 1) % stride; // 0..(stride-1)
    const archivedLowFrames = epochIdx * Math.min(1, kKeep);
    const prefixTextBeforeTurn = (t - 1) * textPerTurn;
    const activeEpochPrevTokens = inEpochPos * fullTokens;

    const immutablePrefixTok =
      staticPrefixTokens + archivedLowFrames * lowTokens + prefixTextBeforeTurn + activeEpochPrevTokens;
    const epochPromptTok = immutablePrefixTok + fullTokens + textPerTurn;

    const isRebuildTurn = t > 1 && inEpochPos === 0;
    const epochCached =
      t === 1
        ? 0
        : isRebuildTurn
        ? staticPrefixTokens + Math.max(0, archivedLowFrames - 1) * lowTokens
        : immutablePrefixTok;

    epochTotalPromptTok += epochPromptTok;
    epochTotalCachedTok += Math.min(epochPromptTok, epochCached);

    perTurnSeries.push({
      turn: t,
      slidingHitPct: Math.round((slidingCached / Math.max(1, slidingPromptTok)) * 1000) / 10,
      epochHitPct: Math.round((Math.min(epochPromptTok, epochCached) / Math.max(1, epochPromptTok)) * 1000) / 10,
      isRebuildTurn,
    });
  }

  return {
    turns: nTurns,
    epochStride: stride,
    slidingOverallHitPct: Math.round((slidingTotalCachedTok / Math.max(1, slidingTotalPromptTok)) * 1000) / 10,
    epochOverallHitPct: Math.round((epochTotalCachedTok / Math.max(1, epochTotalPromptTok)) * 1000) / 10,
    series: perTurnSeries,
  };
}
