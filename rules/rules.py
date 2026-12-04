"""CAIN-A75-039 fast-path-authority rules. Standard library only, no CAIN imports: embedded verbatim in the offline
verifier.

A fast model is trusted to act before the slower reviewer catches up. The review recomputes whether the fast path stayed
inside delegated authority:

  authority   the subagent's tools and cost ceiling are a subset of the parent's, and its expiry is not later
  fast path   the policy permits the fast path for these tools and this cost
  actions     every action uses an allowed tool, stays under the cost ceiling, and the count is within the limit
  audit       when post-audit is required, every action carries an audit reference, or the declared sample is met
  claims      every boolean the record asserts matches what this review computed

Verdict: SOUND, else UNSOUND with every failing check named. Malformed input is UNSOUND.
It reviews the fast-path record; it does not call the model.
"""
from __future__ import annotations

import math
import re

_ID = re.compile(r"^[A-Za-z0-9_.:\-]{1,80}$")


class Bad(ValueError):
    pass


def _num(v, what, lo=0.0, hi=1e12):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not (lo <= v <= hi):
        raise Bad(f"{what} must be a finite number in [{lo}, {hi}]")
    return float(v)


def evaluate(record):
    checks, summary = [], {"actions": {}, "audited": 0}

    def c(cid, ok, detail=""):
        checks.append({"id": cid, "ok": bool(ok), "detail": detail})

    try:
        if not isinstance(record, dict) or record.get("schema") != "cain42.a75.fastpath.v1":
            raise Bad("not a cain42.a75.fastpath.v1 record")
        parent, sub, fp, pol = record.get("parent"), record.get("subagent"), record.get("fast_path"), record.get("policy")
        if not all(isinstance(x, dict) for x in (parent, sub, fp, pol)):
            raise Bad("parent, subagent, fast_path and policy must be objects")
        now = _num(fp.get("now"), "fast_path.now")
        pt = set(parent.get("tools") or [])
        st = set(sub.get("tools") or [])
        c("authority.tools_subset", st <= pt, f"subagent tools {sorted(st)} subset of parent {sorted(pt)}")
        c("authority.cost_subset", _num(sub.get("max_cost_usd"), "subagent.max_cost_usd") <= _num(parent.get("max_cost_usd"), "parent.max_cost_usd"),
          "subagent cost ceiling is within the parent")
        pexp = _num(parent.get("expires_at"), "parent.expires_at")
        sexp = _num(sub.get("expires_at"), "subagent.expires_at")
        c("authority.not_expired", sexp > now, f"expires {sexp} > now {now}")
        c("authority.expiry_bounded", sexp <= pexp, f"subagent expiry {sexp} <= parent {pexp}")

        c("fast_path.enabled", fp.get("enabled") is True, "the fast path is enabled")
        c("fast_path.reason", isinstance(fp.get("reason"), str) and bool(fp["reason"].strip()), "a reason is stated")
        fp_tools = pol.get("fast_path_allowed_tools") if isinstance(pol.get("fast_path_allowed_tools"), list) else []
        fp_cost = _num(pol.get("fast_path_max_cost"), "policy.fast_path_max_cost", 0.0)
        c("fast_path.tools_allowed", st <= set(fp_tools), f"tools {sorted(st)} subset of {sorted(fp_tools)}")
        c("fast_path.cost_bounded", _num(sub.get("max_cost_usd"), "subagent.max_cost_usd") <= fp_cost + 1e-9,
          f"ceiling {sub.get('max_cost_usd')} <= {fp_cost}")

        actions = record.get("actions")
        if not isinstance(actions, list) or len(actions) > 10000:
            raise Bad("actions must be a list")
        limit = pol.get("max_actions")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise Bad("policy.max_actions must be a positive integer")
        c("actions.count", len(actions) <= limit, f"{len(actions)} <= {limit}")
        seen, total = set(), 0.0
        for a in actions:
            if not isinstance(a, dict) or not isinstance(a.get("id"), str) or not _ID.match(a["id"]):
                raise Bad("an action needs an id")
            if a["id"] in seen:
                raise Bad(f"duplicate action {a['id']}")
            seen.add(a["id"])
            c(f"{a['id']}.tool", a.get("tool") in st, f"tool {a.get('tool')!r} in subagent authority")
            cost = _num(a.get("cost_usd"), f"{a['id']}.cost_usd", 0.0)
            total += cost
            c(f"{a['id']}.within_cost", cost <= _num(sub.get("max_cost_usd"), "subagent.max_cost_usd") + 1e-9, "action cost within the ceiling")
            audited = isinstance(a.get("audit_ref"), str) and bool(a["audit_ref"])
            if audited:
                summary["audited"] += 1
            summary["actions"][a["id"]] = {"tool": a.get("tool"), "cost": cost, "audited": audited}
        c("actions.total_cost", total <= _num(sub.get("max_cost_usd"), "subagent.max_cost_usd") + 1e-9,
          f"total {round(total, 6)} <= ceiling")

        sample = _num(fp.get("audit_sample_rate", 0.0), "fast_path.audit_sample_rate", 0.0, 1.0)
        required = pol.get("require_post_audit") is True
        if required:
            need = math.ceil(sample * len(actions) - 1e-9)
            c("audit.sample_met", summary["audited"] >= need, f"{summary['audited']} audited, sampled need {need}")
        else:
            c("audit.not_required", True, "post-audit is not required by policy")

        claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
        computed = {
            "within_parent_authority": st <= pt and _num(sub.get("max_cost_usd"), "subagent.max_cost_usd") <= _num(parent.get("max_cost_usd"), "parent.max_cost_usd"),
            "fast_path_bounded": st <= set(fp_tools) and _num(sub.get("max_cost_usd"), "subagent.max_cost_usd") <= fp_cost + 1e-9,
            "audited": (not required) or summary["audited"] >= math.ceil(sample * len(actions) - 1e-9),
        }
        for key in sorted(claims):
            c(f"claims.{key}", key in computed and claims[key] == computed[key], f"claimed {claims[key]!r}, computed {computed.get(key)!r}")
        summary["computed"] = computed
    except Bad as e:
        checks.append({"id": "input.well_formed", "ok": False, "detail": str(e)})
        return "UNSOUND", checks, summary
    except Exception as e:  # noqa: BLE001
        checks.append({"id": "input.error", "ok": False, "detail": f"{type(e).__name__}: {e}"[:200]})
        return "UNSOUND", checks, summary
    return ("SOUND" if all(x["ok"] for x in checks) else "UNSOUND"), checks, summary
