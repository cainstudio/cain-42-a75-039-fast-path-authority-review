# Fast-Path Authority Review

**SKU:** CAIN-A75-039  
**Development:** #39 Faster models for collaborative subagents  
**Product status:** DELIVERABLE  
**Engine:** `fast_path_authority` (`cain_a75_engines/fastpath/engine.py`)  
**Profile:** `latency_sensitive_retrieval`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: parent subset, fast-path policy, per-action authority and audit sample recomputed; 17/17 fast-path-failure cases as expected

- **latency_sensitive_retrieval**: VERIFIED
- **honest_fast_path**: SOUND
- **authority_escalation**: UNSOUND
- **cost_escalation**: UNSOUND
- **subagent_expired**: UNSOUND
- **expiry_beyond_parent**: UNSOUND
- **fast_tool_not_allowed**: UNSOUND
- **fast_cost_above_policy**: UNSOUND
- **too_many_actions**: UNSOUND
- **action_over_ceiling**: UNSOUND
- **action_tool_outside_authority**: UNSOUND
- **audit_sample_not_met**: UNSOUND
- **fast_path_disabled**: UNSOUND
- **duplicate_action**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the fast-path record. It does not call the model, prove its output is correct, or prove a sampled audit caught every issue. The run is Ed25519-signed; pin the issuer key out of band.

This is a bounded run on a sample. It is not an assessment of any production system, not a
certification, and not a signed attestation. The accompanying `manifest.json` records SHA-256
hashes so a recipient can detect a changed file. The manifest is not a signature and not an
attestation; it does not prove who produced the artifact.

## What this is not

- Not a vendor integration, partnership or endorsement.
- Not legal, tax, clinical, insurance or safety advice.
- Not a third-party audit, SOC 2 report, ISO certification or patent filing.
- Not a production write action: no downstream tool was called.

Prices and packaging are proposals. Built by a three-person team.
