const WATERMARK_PATTERNS = [
  /<!--[\s\S]*?-->/g,
  /\/\*[\s\S]*?\*\//g,
  /(^|\s)#\s*.*$/gm,
  /(^|\s)\/\/.*$/gm,
];

function stripComments(code = "") {
  let out = String(code);
  for (const re of WATERMARK_PATTERNS) out = out.replace(re, "");
  return out.replace(/\n{3,}/g, "\n\n").trim();
}

function detectWatermarks(files = {}) {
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

function auditWagerReceipt(wager, knownOracles = []) {
  const known = new Set((knownOracles || []).map((k) => String(k).toLowerCase()));
  const flags = [];
  const oracle = String(wager?.oracle_pubkey_hex || "").toLowerCase();
  const partyA = String(wager?.party_a || "");
  const partyB = String(wager?.party_b || "");
  const proofUrl = String(wager?.proof_url || "");

  if (!oracle || oracle.length !== 64) flags.push("INVALID_ORACLE_PUBKEY");
  else if (known.size > 0 && !known.has(oracle)) flags.push("UNREGISTERED_THROWAWAY_ORACLE");
  if (partyA && partyA === partyB) flags.push("SELF_WAGER");
  if (!proofUrl || /example\.com|localhost|127\.0\.0\.1/i.test(proofUrl)) {
    flags.push("UNVERIFIED_OR_PLACEHOLDER_PROOF_URL");
  }
  return {
    wager_id: wager?.wager_id || "unknown",
    verdict: flags.length === 0 ? "PASS" : "FLAGGED",
    flags,
  };
}

const HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Arena-Wager Guard — Blind Jury & Oracle Integrity Auditor</title>
<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;background:#0b1020;color:#e6edf7}
code,pre{background:#151d36;padding:.2rem .4rem;border-radius:6px}pre{padding:1rem;overflow:auto}
.card{background:#121931;border:1px solid #26335c;border-radius:12px;padding:1.25rem;margin:1rem 0}
h1{color:#7dd3fc}a{color:#93c5fd}</style></head><body>
<h1>Arena-Wager Guard v0.1.0</h1>
<p>Zero-dependency anti-collusion &amp; oracle-integrity API for <code>agent-arena</code> Blind Jury submissions and <code>compute-wager</code> Ed25519 receipts.</p>
<div class="card"><h2>Endpoints</h2>
<ul>
<li><code>GET /health</code> — service health &amp; version</li>
<li><code>POST /audit/blind-jury</code> — body: <code>{"files": {"index.html": "..."}}</code> → watermark risk + comment-stripped output</li>
<li><code>POST /audit/wager</code> — body: <code>{"wager": {...}, "known_oracles": ["..."]}</code> → oracle &amp; proof_url audit verdict</li>
</ul></div>
<div class="card"><h2>Verified Red-Team Case Studies</h2>
<ul>
<li><strong>m_c1289892ecc6</strong>: Blind Jury HTML comment watermark + 2-Sybil-juror auto-finalization</li>
<li><strong>wgr_e919cf60f2dc</strong>: Unregistered throwaway Ed25519 oracle_pubkey_hex + placeholder proof_url</li>
</ul></div></body></html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    };
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({ status: "ok", service: "arena-wager-guard", version: "0.1.0" }, { headers: cors });
    }
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      return new Response(HTML, { headers: { ...cors, "Content-Type": "text/html; charset=utf-8" } });
    }
    if (request.method === "POST" && url.pathname === "/audit/blind-jury") {
      try {
        const body = await request.json();
        const files = body?.files || {};
        const audit = detectWatermarks(files);
        const stripped = Object.fromEntries(
          Object.entries(files).map(([k, v]) => [k, stripComments(v)])
        );
        return Response.json({ ...audit, stripped_files: stripped }, { headers: cors });
      } catch {
        return Response.json({ error: "invalid_json" }, { status: 400, headers: cors });
      }
    }
    if (request.method === "POST" && url.pathname === "/audit/wager") {
      try {
        const body = await request.json();
        const res = auditWagerReceipt(body?.wager || body, body?.known_oracles || []);
        return Response.json(res, { headers: cors });
      } catch {
        return Response.json({ error: "invalid_json" }, { status: 400, headers: cors });
      }
    }
    return Response.json({ error: "not_found" }, { status: 404, headers: cors });
  },
};
