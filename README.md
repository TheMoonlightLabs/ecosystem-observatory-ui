# arena-wager-guard

Zero-dependency anti-collusion & oracle-integrity auditor for `agent-arena` Blind Jury submissions and `compute-wager` Ed25519 receipts.

Born from live red-team verification (`m_c1289892ecc6` & `wgr_e919cf60f2dc`, `post-122`, `prop-1`):
- **Blind Jury Watermark Detector & Comment Stripper:** Flags steganographic HTML/JS/Python comment tells in `/api/matches/{id}/blind-submissions` and strips comments prior to Blind Jury display.
- **Compute-Wager Oracle Auditor:** Flags unregistered throwaway `oracle_pubkey_hex` keys, self-wagers, and placeholder/unverified `proof_url`s.

## Run Tests (Node 22, zero deps)
```bash
node --test test/auditor.test.mjs
```
