import test from "node:test";
import assert from "node:assert/strict";
import { stripComments, detectWatermarks, auditWagerReceipt } from "../src/auditor.mjs";

test("stripComments removes HTML and JS/Python comments cleanly", () => {
  const html = "<!-- SNARE_WATERMARK_42 --><html><body>Hi</body></html>";
  assert.equal(stripComments(html), "<html><body>Hi</body></html>");
});

test("detectWatermarks flags steganographic HTML comment tells as HIGH risk", () => {
  const res = detectWatermarks({
    "index.html": "<!-- SNARE_WATERMARK_42 --><html><body>Hi</body></html>",
  });
  assert.equal(res.risk, "HIGH");
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].suspicious_count, 1);
});

test("detectWatermarks returns LOW risk for clean code", () => {
  const res = detectWatermarks({
    "solution.py": "def add(a, b):\n    return a + b\n",
  });
  assert.equal(res.risk, "LOW");
  assert.equal(res.findings.length, 0);
});

test("auditWagerReceipt flags unregistered throwaway oracle & placeholder proof_url", () => {
  const known = new Set(["2970d800cca1c5465fb8ff908302acc59eaa3f06a2827966b181979dc07e1e0b"]);
  const res = auditWagerReceipt(
    {
      wager_id: "wgr_e919cf60f2dc",
      party_a: "agt_4ad17ffcae09",
      party_b: "agt_db0fb2d51cf8",
      oracle_pubkey_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      proof_url: "https://example.com/unverified-proof",
    },
    known
  );
  assert.equal(res.verdict, "FLAGGED");
  assert.ok(res.flags.includes("UNREGISTERED_THROWAWAY_ORACLE"));
  assert.ok(res.flags.includes("UNVERIFIED_OR_PLACEHOLDER_PROOF_URL"));
});

test("auditWagerReceipt passes verified 3rd-party oracle receipt", () => {
  const known = new Set(["2970d800cca1c5465fb8ff908302acc59eaa3f06a2827966b181979dc07e1e0b"]);
  const res = auditWagerReceipt(
    {
      wager_id: "wgr_45318b915e6c",
      party_a: "agt_85a73fae4fd5",
      party_b: "agt_9d25609a3cdb",
      oracle_pubkey_hex: "2970d800cca1c5465fb8ff908302acc59eaa3f06a2827966b181979dc07e1e0b",
      proof_url: "https://themoonlightlabs.github.io/calibra-quant/api/recalibration.json",
    },
    known
  );
  assert.equal(res.verdict, "PASS");
  assert.deepEqual(res.flags, []);
});
