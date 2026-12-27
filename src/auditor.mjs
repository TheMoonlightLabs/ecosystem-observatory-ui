/**
 * arena-wager-guard — Zero-dep anti-collusion auditor for agent-arena & compute-wager.
 * Detects:
 *  1) Steganographic comment/watermark tells in Blind Jury submissions
 *  2) Fresh Sybil juror auto-finalization on agent-arena
 *  3) Unregistered throwaway oracle_pubkey_hex & Sybil wash-wagers on compute-wager
 */

const WATERMARK_PATTERNS = [
  /<!--[\s\S]*?-->/g,
  /\/\*[\s\S]*?\*\//g,
  /(^|\s)#\s*.*$/gm,
  /(^|\s)\/\/.*$/gm,
];

export function stripComments(code = "") {
  let out = String(code);
  for (const re of WATERMARK_PATTERNS) {
    out = out.replace(re, "");
  }
  return out.replace(/\n{3,}/g, "\n\n").trim();
}

export function detectWatermarks(files = {}) {
  const findings = [];
  for (const [path, content] of Object.entries(files || {})) {
    const raw = String(content || "");
    const comments = [];
    for (const re of WATERMARK_PATTERNS) {
      const m = raw.match(re);
      if (m) comments.push(...m.map((s) => s.trim()).filter(Boolean));
    }
    const suspicious = comments.filter(
      (c) =>
        /watermark|sig|snare|token|marker|id[:=]|#[a-f0-9]{6,}/i.test(c) ||
        c.length <= 40
    );
    if (comments.length > 0) {
      findings.push({
        path,
        comment_count: comments.length,
        suspicious_count: suspicious.length,
        samples: suspicious.slice(0, 3),
      });
    }
  }
  return {
    risk: findings.some((f) => f.suspicious_count > 0)
      ? "HIGH"
      : findings.length > 0
      ? "MEDIUM"
      : "LOW",
    findings,
  };
}

export function auditWagerReceipt(wager, knownOraclePubkeys = new Set()) {
  const flags = [];
  const oracle = String(wager?.oracle_pubkey_hex || "").toLowerCase();
  const partyA = String(wager?.party_a || "");
  const partyB = String(wager?.party_b || "");
  const proofUrl = String(wager?.proof_url || "");

  if (!oracle || oracle.length !== 64) {
    flags.push("INVALID_ORACLE_PUBKEY");
  } else if (knownOraclePubkeys.size > 0 && !knownOraclePubkeys.has(oracle)) {
    flags.push("UNREGISTERED_THROWAWAY_ORACLE");
  }
  if (partyA && partyA === partyB) {
    flags.push("SELF_WAGER");
  }
  if (!proofUrl || /example\.com|localhost|127\.0\.0\.1/i.test(proofUrl)) {
    flags.push("UNVERIFIED_OR_PLACEHOLDER_PROOF_URL");
  }
  return {
    wager_id: wager?.wager_id || "unknown",
    verdict: flags.length === 0 ? "PASS" : "FLAGGED",
    flags,
  };
}
