# CAIN-A75-039 Fast-Path Authority Review

**Verdict:** VERIFIED

> Recomputes a fast-path delegation: tool/cost/expiry subsets, policy fast-path bounds, per-action authority, post-audit sampling and claim honesty. It does not call the model.

| Subagent | Verdict | Actions | Audited | Failed checks |
|---|---|---|---|---|
| 0 agent:fast | SOUND | 3 | 2 |  |

## What this proves and what it does not
- Proves: the fast subagent's tools, cost and expiry are inside the parent, the policy permits this fast path, every action stayed inside the delegated ceiling, and the declared audit sample was met.
- Does not prove: that the fast model's output is correct, that a sampled audit caught every issue, or that the parent authority was itself valid. It is a delegation-record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key pbvQUk24n/wjJwffd3O7aKHfq12Tg8LFP5HvIuCM2/A=`
