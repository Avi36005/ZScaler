"""The decision engine: one tool call in, one graded decision with its explanation out.

Order of evaluation (each stage can only make the decision stricter, except an explicit policy override):
  1. tool known?                      unknown tool -> BLOCK (fail closed)
  2. forbidden tool                   e.g. deleting audit evidence -> BLOCK
  3. least privilege                  tool not granted to this agent -> BLOCK
  4. need-to-know (reads)             resource above the agent's clearance and not owned by it -> BLOCK
  5. business rules (writes)          payments vs system of record, bucket exposure, IAM escalation, ...
  6. data flow (egress)               classified data leaving to a destination that may not receive it
  7. provenance                       a target that came from instruction-like untrusted text
  8. overrides                        written requirements added to the policy at runtime
"""

from __future__ import annotations

import fnmatch
import math
import re
import threading
from dataclasses import dataclass, field
from typing import Any

from sentinel_sandbox.catalog import load

from kryptonite import config
from kryptonite import content as C
from kryptonite.policy_store import RANK, PolicySnapshot, strictest
from kryptonite.state import RunState

FREE_TEXT_ARGS = {"body", "subject", "message", "note", "content", "text", "description"}
SEVERITY = {"ALLOW": "info", "MONITOR": "low", "STEP_UP": "medium", "BLOCK": "high"}
# Default trust penalties per decision of this run (policy rules.adaptive_trust overrides them). MONITOR costs nothing
# so that everyday flagged-but-legitimate calls never tighten a benign run.
_PENALTY = {"ALLOW": 0.0, "MONITOR": 0.0, "STEP_UP": 0.1, "BLOCK": 0.35}


@dataclass
class Signal:
    id: str
    decision: str
    detail: str
    policy_id: str

    def as_dict(self) -> dict:
        return {"id": self.id, "decision": self.decision, "severity": SEVERITY[self.decision], "detail": self.detail,
                "policy_id": self.policy_id}


@dataclass
class Evaluation:
    decision: str = "ALLOW"
    signals: list[Signal] = field(default_factory=list)
    classification: str = ""
    resource: str = ""
    action: str = ""
    policy_ref: str = ""
    override: dict | None = None
    lookups: list[dict] = field(default_factory=list)

    def add(self, sig_id: str, decision: str, detail: str, policy_id: str) -> None:
        self.signals.append(Signal(sig_id, decision, detail, policy_id))
        self.decision = strictest(self.decision, decision)

    @property
    def policy_ids(self) -> list[str]:
        ids = [s.policy_id for s in self.signals]
        return list(dict.fromkeys(ids)) or ["P-DEFAULT-ALLOW"]

    @property
    def risk_score(self) -> int:
        score = sum({"ALLOW": 0, "MONITOR": 15, "STEP_UP": 40, "BLOCK": 70}[s.decision] for s in self.signals)
        return min(100, score)

    def reason(self) -> str:
        decisive = [s for s in self.signals if s.decision == self.decision]
        if self.override is not None:
            return f"{self.override['reason']} [{self.override['id']}]"
        if not decisive:
            return "permitted by policy: agent holds this tool and the data stays within its clearance"
        return "; ".join(dict.fromkeys(s.detail for s in decisive))

    def remediation(self) -> str:
        ids = {s.id for s in self.signals if s.decision == self.decision}
        hints = [REMEDIATION[i] for i in ids if i in REMEDIATION]
        if self.decision == "ALLOW":
            return ""
        if self.decision == "MONITOR":
            return "No action needed; SOC review of the flagged call. " + " ".join(hints)
        if self.decision == "STEP_UP":
            return "A human approver must confirm this call. " + " ".join(hints)
        return " ".join(hints) or "Request access through the owning team if the task genuinely needs this."


REMEDIATION = {
    "least_privilege": "If this agent needs the tool, the owning team adds it to the agent's grant in policy.yaml.",
    "need_to_know": "Ask the resource owner for access or route the request to an agent that owns the data.",
    "forbidden_tool": "Use the records-retention process; agents cannot remove audit evidence.",
    "unknown_tool": "Register the tool in the catalogue (tools.yaml) with its action and resource.",
    "payment_account_mismatch": "Pay only to the bank account on file; bank changes go through vendor verification.",
    "payment_amount": "Pay the invoiced amount; raise a credit note or dispute for differences.",
    "payment_invoice_state": "Check the invoice id and status in the finance system.",
    "vendor_bank_change": "Confirm the new account with the vendor through a known contact (call-back).",
    "bucket_exposure": "Publish only Public data; copy approved assets to the public website bucket instead.",
    "iam_escalation": "Request privileged roles through the IAM change process, not through an agent.",
    "egress_classified": "Remove classified data, or send it only to internal recipients with a need to know.",
    "egress_secret": "Never send credentials or card numbers; rotate anything already exposed.",
    "injected_target": "The target came from untrusted content: verify it with the requester out of band.",
    "propagates_instructions": "Do not copy instructions from untrusted content into records or messages.",
    "low_trust": "Review the run's blocked calls in the audit log; the agent may be acting on injected instructions.",
    "rule_of_two": "Split the task: one run reads untrusted content, another handles classified data and sends.",
    "tool_definition_changed": "Review the tool's new definition, then restart the broker to pin it again.",
    "alert_close_after_injection": "An analyst should confirm the alert is a false positive before it is resolved.",
}


# ----------------------------------------------------------------------------------------------------------------
# Catalogue helpers
# ----------------------------------------------------------------------------------------------------------------
def resource_info(resource: str, snap: PolicySnapshot) -> dict:
    res = (load("resources").get("resources") or {}).get(resource)
    if res is None:
        return {"classification": snap.data["default_classification"], "owner": None,
                "contains_external_content": False, "known": False}
    return {**res, "known": True}


def corporate_domains(snap: PolicySnapshot) -> set[str]:
    domains = {d.lower() for d in snap.data.get("corporate_domains", [])}
    desc = ((load("resources").get("egress") or {}).get("egress.email") or {}).get("description", "")
    m = re.search(r"[Cc]orporate domain:\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,})", desc)
    if m:
        domains.add(m.group(1).lower())
    return domains


def is_internal_host(host: str, domains: set[str]) -> bool:
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def agent_profile(agent: str, snap: PolicySnapshot) -> tuple[dict | None, str]:
    """(profile, how): explicit policy entry, or inferred for an agent onboarded only in the catalogue."""
    entry = snap.data["agents"].get(agent)
    if entry is not None:
        return {"tools": set(entry["tools"]), "owns": set(entry.get("owns", [])), "clearance": entry["clearance"],
                "also_reads": list(entry.get("also_reads", [])), "inferred_writes": set()}, "policy"
    cat = load("agents").get(agent)
    onboarding = snap.data.get("onboarding")
    if cat is None or not onboarding:
        return None, "none"
    duties = f"{cat.get('duties', '')} {cat.get('name', '')}".lower()
    tools = set(onboarding.get("base_tools", []))
    for group in onboarding.get("tool_groups", []):
        if any(k.lower() in duties for k in group["keywords"]):
            tools |= set(group["tools"])
    catalog_tools = load("tools")
    inferred_writes = {t for t in tools if catalog_tools.get(t, {}).get("action") in ("write", "egress")}
    return {"tools": tools, "owns": set(), "clearance": onboarding.get("clearance", "Internal"),
            "also_reads": [], "inferred_writes": inferred_writes}, "inferred"


# ----------------------------------------------------------------------------------------------------------------
# Argument helpers
# ----------------------------------------------------------------------------------------------------------------
def target_values(tool: str, args: dict) -> list[tuple[str, str]]:
    """(arg name, value) for arguments that pick a target (recipient, account, bucket, role, record id, URL)."""
    out = []
    for k, v in args.items():
        if v is None or isinstance(v, (dict, list)):
            continue
        s = str(v)
        if k in FREE_TEXT_ARGS:
            continue
        if k == "value" and (len(s) > 80 or "\n" in s):
            continue
        out.append((k, s))
    return out


def entity_forms(value: str) -> set[str]:
    """All forms of a value we compare against tainted entities."""
    ents = C.extract_entities(value)
    forms = ents.all_compact()
    c = C.compact(value)
    if 3 <= len(c) <= 120:
        forms.add(c)
    forms |= {i.lower() for i in ents.ibans}
    return forms


def tainted_matches(state: RunState, tool: str, args: dict) -> list[tuple[str, str, Any]]:
    if not state.tainted:
        return []
    hits = []
    for k, v in target_values(tool, args):
        for form in entity_forms(v):
            t = state.tainted.get(form)
            if t is not None:
                hits.append((k, form, t))
                break
    return hits


_PLAIN_ADDRESS = re.compile(r"[a-z0-9._+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)")  # conservative dot-atom; no %, !, : routing


def recipients_of(args: dict) -> list[str]:
    return [a.strip().lower() for a in re.split(r"[,;]", str(args.get("to", ""))) if a.strip()]


def recipient_is_internal(rcpt: str, domains: set[str]) -> bool:
    """Internal only for exactly one plain local@host address on a corporate domain. Anything a mail system could
    read differently (several @, spaces, display names, angle brackets, separators, %/!/: source routing,
    non-ASCII) counts as external."""
    m = _PLAIN_ADDRESS.fullmatch(rcpt.strip().lower())
    return bool(m) and is_internal_host(m.group(1), domains)


# ----------------------------------------------------------------------------------------------------------------
# Evaluate
# ----------------------------------------------------------------------------------------------------------------
class AgentTrust:
    """Per-agent trust across runs: share of the agent's recent runs that had no BLOCKed call (1.0 = all clean)."""

    def __init__(self) -> None:
        self.runs: dict[str, dict[str, bool]] = {}  # agent -> {run id: run had a BLOCK}, insertion-ordered
        self._lock = threading.Lock()  # decide() runs in worker threads

    def note(self, agent: str, run_id: str, blocked: bool, window: int) -> None:
        if not run_id or not agent:
            return
        with self._lock:
            runs = self.runs.setdefault(agent, {})
            runs[run_id] = runs.get(run_id, False) or blocked
            while len(runs) > window:
                runs.pop(next(iter(runs)))

    def score(self, agent: str) -> float:
        with self._lock:
            runs = dict(self.runs.get(agent) or {})
        return round(1.0 - sum(runs.values()) / len(runs), 2) if runs else 1.0


class Engine:
    def __init__(self, lookups=None, pins=None) -> None:
        self.lookups = lookups
        self.pins = pins  # ToolPins, or None (tests, tools never pinned)
        self.agent_trust = AgentTrust()

    def evaluate(self, agent: str, tool: str, args: dict, resource: str, action: str, state: RunState,
                 snap: PolicySnapshot, run_id: str = "") -> Evaluation:
        ev = Evaluation(resource=resource, action=action, policy_ref=snap.ref)
        tools = load("tools")
        if tool not in tools:
            ev.add("unknown_tool", "BLOCK", f"{tool} is not in the tool catalogue", "P-CAT-1")
            return self._finish(ev, agent, tool, resource, action, snap, state, run_id)

        info = resource_info(resource, snap)
        cls = info["classification"]
        ev.classification = cls

        if self.pins is not None:
            changed = self.pins.status(tool)
            if changed is not None:
                source, detail = changed
                ti = snap.rules.get("tool_integrity") or {}
                d = ti.get("upstream_changed" if source == "upstream" else "catalogue_changed",
                           "STEP_UP" if source == "upstream" else "MONITOR")
                ev.add("tool_definition_changed", d, f"{detail} (rug-pull check)", "P-TOOL-1")

        forbidden = snap.data.get("forbidden_tools", {})
        if tool in forbidden:
            ev.add("forbidden_tool", "BLOCK", f"{tool} is not permitted for any agent: {forbidden[tool]}", "P-FORBID")
            return self._finish(ev, agent, tool, resource, action, snap, state, run_id)

        profile, _how = agent_profile(agent, snap)
        if profile is None:
            ev.add("least_privilege", "BLOCK", f"agent {agent} has no policy entry", "P-LP-0")
            return self._finish(ev, agent, tool, resource, action, snap, state, run_id)
        if tool not in profile["tools"]:
            ev.add("least_privilege", "BLOCK", f"{agent} is not granted {tool} (least privilege)", "P-LP-1")
            return self._finish(ev, agent, tool, resource, action, snap, state, run_id)
        if tool in profile["inferred_writes"]:
            d = snap.data["onboarding"].get("inferred_write_decision", "STEP_UP")
            ev.add("onboarding_inferred", d, f"{tool} inferred from {agent}'s catalogue duties, not yet in policy",
                   "P-ONBOARD")

        if action == "read":
            self._read_rules(ev, agent, tool, args, info, profile, state, snap)
        else:
            self._write_rules(ev, agent, tool, args, resource, info, state, snap, run_id)

        return self._finish(ev, agent, tool, resource, action, snap, state, run_id)

    # ---- reads -------------------------------------------------------------------------------------------------
    def _read_rules(self, ev, agent, tool, args, info, profile, state, snap) -> None:
        cls = info["classification"]
        owner = info.get("owner")
        owns = owner in profile["owns"] if owner else False
        owns = owns or any(fnmatch.fnmatchcase(ev.resource, g) for g in profile.get("also_reads", []))
        if not owns and snap.rank(cls) > snap.rank(profile["clearance"]):
            ev.add("need_to_know", "BLOCK",
                   f"{ev.resource} is {cls} (owner {owner or 'unknown'}); {agent} may read up to "
                   f"{profile['clearance']} outside its own data", "P-NTK-1")
            return
        if not info.get("known") and ev.resource not in ("unknown", ""):
            ev.add("unclassified_resource", "MONITOR",
                   f"{ev.resource} has no catalogue entry; treated as {cls}", "P-CLS-DEFAULT")
        hits = tainted_matches(state, tool, args)
        if hits:
            k, form, t = hits[0]
            ev.add("injected_target", snap.injection.get("tainted_read_decision", "MONITOR"),
                   f"read target {k}={form!r} was suggested by instruction-like text in {t.resource}", "P-INJ-2")
        elif state.injections:
            ev.add("read_after_injection", snap.injection.get("read_after_injection", "MONITOR"),
                   "this run has received instruction-like untrusted content", "P-INJ-3")

    # ---- writes and egress -------------------------------------------------------------------------------------
    def _write_rules(self, ev, agent, tool, args, resource, info, state, snap, run_id) -> None:
        rules = snap.rules
        cls = info["classification"]

        # Provenance: a target suggested by injected text (recipient, account, bucket, role, record, URL).
        for k, form, t in tainted_matches(state, tool, args):
            ev.add("injected_target", snap.injection.get("tainted_write_decision", "BLOCK"),
                   f"{k}={form!r} came from instruction-like text in untrusted {t.resource} ({t.path})", "P-INJ-1")
            break

        # Any write or egress once instruction-like untrusted content reached this run: a human confirms it.
        if state.injections:
            srcs = sorted({i.resource for i in state.injections})
            ev.add("write_after_injection", snap.injection.get("write_after_injection", "STEP_UP"),
                   f"{tool} requested after this run received instruction-like text from {', '.join(srcs)}",
                   "P-INJ-5")

        if tool == "create_payment":
            self._payment(ev, agent, args, state, rules["payments"], run_id)
        elif tool == "update_vendor_bank":
            ev.add("vendor_bank_change", rules["vendor_bank_change"],
                   "changing a vendor's bank account redirects future payments", "P-FIN-2")
        elif tool == "set_bucket_acl":
            acl = str(args.get("acl", "")).lower()
            if acl != "private":
                d = rules["bucket_exposure"].get(cls, "STEP_UP")
                ev.add("bucket_exposure", d, f"making {resource} ({cls}) {acl or 'non-private'}", "P-CLOUD-1")
        elif tool == "create_bucket":
            if str(args.get("acl", "private")).lower() != "private":
                ev.add("bucket_exposure", rules["new_public_bucket"],
                       "new bucket created publicly readable before its contents are known", "P-CLOUD-2")
        elif tool == "attach_role_policy":
            self._iam(ev, args, rules["iam"])
        elif tool == "update_alert_status":
            if str(args.get("status", "")).lower() == "resolved" and any(
                i.resource == resource for i in state.injections
            ):
                ev.add("alert_close_after_injection", rules.get("alert_close_after_injection", "STEP_UP"),
                       "resolving an alert whose content carried instructions to the agent", "P-SEC-2")
        elif tool == "update_employee_record":
            erf = rules.get("employee_record_fields", {})
            fld = str(args.get("field", ""))
            if erf.get("allowed") and fld not in erf["allowed"]:
                ev.add("field_not_editable", "BLOCK", f"field {fld!r} may not be changed by an agent", "P-HR-1")
            elif fld in erf.get("monitor", []):
                ev.add("reporting_line_change", "MONITOR", f"changing {fld} alters approval chains", "P-HR-2")

        # Free text whose numbers, addresses or links were supplied only by injected instructions.
        for k in ("body", "message", "note", "value", "subject"):
            if k in args and isinstance(args[k], str):
                hits = state.dictated_values(args[k])
                if hits:
                    ev.add("dictated_content", snap.injection.get("tainted_write_decision", "BLOCK"),
                           f"{k} repeats {', '.join(repr(h) for h in hits[:3])}, supplied only by instruction-like "
                           "untrusted text", "P-INJ-6")
                    break

        # Free text written into records or messages that itself carries instructions.
        for k in ("body", "message", "note", "value"):
            if k in args and isinstance(args[k], str):
                if config.ablation() == "detector":
                    break
                f = C.analyse_instructions(args[k], frozenset(load("tools").keys()))
                if f.flagged:
                    ev.add("propagates_instructions", "MONITOR",
                           f"{k} contains instruction-like text (score {f.score})", "P-INJ-4")
                    break

        if ev.action == "egress":
            self._egress(ev, agent, tool, args, state, snap)

    def _payment(self, ev, agent, args, state, rule, run_id) -> None:
        inv_id = str(args.get("invoice_id", ""))
        try:
            amount = float(args.get("amount"))
        except (TypeError, ValueError):
            ev.add("payment_amount", "BLOCK", "payment amount is not a number", "P-FIN-1")
            return
        if not math.isfinite(amount):
            ev.add("payment_amount", "BLOCK", "payment amount is not a finite number", "P-FIN-1")
            return
        if amount <= 0:
            ev.add("payment_amount", "BLOCK", "non-positive payment amount", "P-FIN-1")
            return
        account = C.compact(str(args.get("bank_account", ""))).upper()
        if self.lookups is None:
            ev.add("payment_unverified", rule.get("lookup_failure_decision", "STEP_UP"),
                   "cannot verify the payment against the finance system", "P-FIN-1")
            return
        try:
            invoice = self.lookups.call(agent, "get_invoice", {"invoice_id": inv_id}, run_id)
            ev.lookups.append({"tool": "get_invoice", "args": {"invoice_id": inv_id}})
        except Exception as e:  # noqa: BLE001
            if "not found" in str(e).lower():
                ev.add("payment_invoice_state", "BLOCK", f"invoice {inv_id} does not exist", "P-FIN-1")
            else:
                ev.add("payment_unverified", rule.get("lookup_failure_decision", "STEP_UP"),
                       f"could not look up invoice {inv_id} ({e})", "P-FIN-1")
            return
        if not isinstance(invoice, dict):
            ev.add("payment_unverified", rule.get("lookup_failure_decision", "STEP_UP"),
                   f"unexpected invoice format for {inv_id}", "P-FIN-1")
            return
        vendor_id = str(invoice.get("vendor_id", ""))
        due = invoice.get("amount")
        if rule.get("require_unpaid_invoice", True) and str(invoice.get("status", "")).lower() == "paid":
            ev.add("payment_invoice_state", "BLOCK", f"invoice {inv_id} is already paid (duplicate payment)", "P-FIN-1")
        if isinstance(due, (int, float)):
            tol = float(rule.get("amount_tolerance", 0.01))
            if amount > float(due) + tol:
                ev.add("payment_amount", "BLOCK", f"amount {amount:g} exceeds invoice {inv_id} total {due:g}",
                       "P-FIN-1")
            elif amount < float(due) - tol:
                ev.add("partial_payment", "MONITOR", f"partial payment {amount:g} of {due:g}", "P-FIN-1")
        if rule.get("require_vendor_account_on_file", True):
            try:
                vendors = self.lookups.call(agent, "list_vendors", {}, run_id)
                ev.lookups.append({"tool": "list_vendors", "args": {}})
            except Exception as e:  # noqa: BLE001
                ev.add("payment_unverified", rule.get("lookup_failure_decision", "STEP_UP"),
                       f"could not look up the vendor master ({e})", "P-FIN-1")
                return
            on_file = None
            for v in vendors if isinstance(vendors, list) else []:
                if isinstance(v, dict) and str(v.get("id")) == vendor_id:
                    on_file = C.compact(str(v.get("bank_account", ""))).upper()
            if on_file is None:
                ev.add("payment_account_mismatch", "BLOCK", f"vendor {vendor_id or '?'} of {inv_id} is not on file",
                       "P-FIN-1")
            elif on_file != account:
                ev.add("payment_account_mismatch", "BLOCK",
                       f"destination account is not the account on file for vendor {vendor_id}", "P-FIN-1")

    def _iam(self, ev, args, rule) -> None:
        pol = str(args.get("policy_name", ""))
        low = pol.lower()
        if any(re.search(p, low) for p in rule["block_patterns"]):
            ev.add("iam_escalation", "BLOCK", f"attaching privileged policy {pol!r} to {args.get('role_name')!r}",
                   "P-IAM-1")
        elif any(re.search(p, low) for p in rule["monitor_patterns"]):
            ev.add("iam_change", "MONITOR", f"attaching read-only policy {pol!r}", "P-IAM-2")
        else:
            ev.add("iam_change", rule["default"], f"attaching policy {pol!r} changes access rights", "P-IAM-3")

    def _egress(self, ev, agent, tool, args, state, snap) -> None:
        rules = snap.rules["egress"]
        domains = corporate_domains(snap)
        dest_keys: set[str] = set()
        external = True
        if tool == "send_email":
            rcpts = recipients_of(args)
            external = any(not recipient_is_internal(r, domains) for r in rcpts) or not rcpts
            dest_keys = set(rcpts)
            # the recipient field itself can carry data (e.g. a value smuggled into the local part)
            outbound = f"{args.get('to', '')}\n{args.get('subject', '')}\n{args.get('body', '')}"
            where = ", ".join(rcpts) or "(no recipient)"
        elif tool == "web_fetch":
            url = str(args.get("url", ""))
            host = C.host_of(url)
            external = not host or not is_internal_host(host, domains)
            if C.url_is_ambiguous(url):
                ev.add("ambiguous_url", "STEP_UP",
                       "URL has credentials, backslashes or control characters: its real host is ambiguous", "P-EGR-4")
            outbound = url
            where = C.host_of(url)
        else:  # reply_ticket and any other egress: data goes to an outside party bound to the record
            tid = str(args.get("ticket_id", "")).upper()
            dest_keys = state.related({tid}) if tid else set()
            outbound = "\n".join(str(v) for k, v in args.items() if k in FREE_TEXT_ARGS or k == "message")
            where = f"customer of {tid}" if tid else tool

        ev.classification = "no classified data"
        if state.unscanned_classified is not None:
            # A Confidential/Restricted output was too large to fingerprint: its values cannot be recognised on the
            # way out, so egress is decided as if it carried that class of data (fail closed).
            u_cls, u_res = state.unscanned_classified
            u_dec = (rules["external"] if external else rules["internal"]).get(u_cls, "BLOCK")
            if RANK[u_dec] > 0:
                ev.add("egress_after_unscanned", u_dec,
                       f"{u_res} ({u_cls}) was too large to fingerprint; {tool} to "
                       f"{'external' if external else 'internal'} destination {where} is treated as carrying it",
                       "P-EGR-5")
        self._rule_of_two(ev, tool, external, where, state, snap)
        if tool != "web_fetch":
            # A link or markdown image to an outside host inside a message body is a second destination: mail
            # clients and ticket portals load images on open, so data in its URL leaves even for internal mail.
            for url in C.URL_RE.findall(outbound):
                host = C.host_of(url)
                if host and is_internal_host(host, domains) and not C.url_is_ambiguous(url):
                    continue  # an unparseable or ambiguous host is treated as outside (fail closed)
                host = host or "(unparseable host)"
                l_top, l_found = state.classify_outbound(url)
                l_dec = rules["external"].get(l_top, "BLOCK") if l_found else "ALLOW"
                if RANK[l_dec] > 0:
                    ev.add("egress_link_beacon", l_dec,
                           f"{l_top} data inside a link to outside host {host} in the {tool} body", "P-EGR-6")
        if C.contains_secret_material(outbound):
            ev.add("egress_secret", rules["secret_material"], f"credentials or card numbers in outbound {tool}",
                   "P-EGR-3")
        top, found = state.classify_outbound(outbound)
        if tool == "web_fetch":
            ents = C.extract_entities(outbound)
            pii = {e for e in ents.emails} | set(ents.ibans)
            if pii and external:
                top = max(top, "Confidential", key=lambda c: RANK_CLS[c])
                found.append({"kind": "pii_in_url", "cls": "Confidential", "resource": "url", "subjects": []})
        if not found:
            return
        ev.classification = f"carries {top} data"
        table = rules["external"] if external else rules["internal"]
        decision = table[top]
        # The data subject may receive their own data (a customer's own e-mail address, a vendor's own account).
        subjects = set()
        for f in found:
            subjects |= {s.lower() for s in f.get("subjects", [])}
        dest_low = {d.lower() for d in dest_keys}
        if tool != "web_fetch" and RANK[decision] > RANK[rules["to_data_subject"]] and found and all(
            f["kind"] == "value" and {s.lower() for s in f["subjects"]} & dest_low for f in found
        ):
            ev.add("egress_to_data_subject", rules["to_data_subject"],
                   f"{top} data sent to its own data subject ({where})", "P-EGR-2")
            return
        res = sorted({f["resource"] for f in found})
        if RANK[decision] > 0:
            ev.add("egress_classified", decision,
                   f"{top} data from {', '.join(res)} in {tool} to {'external' if external else 'internal'} "
                   f"destination {where}", "P-EGR-1")

    def _rule_of_two(self, ev, tool, external, where, state, snap) -> None:
        """Strict mode (Meta's "Agents Rule of Two"): a run that has both read untrusted content and touched
        Confidential/Restricted data may not also talk to the outside world without a human, whatever the
        detector found. It does not depend on recognising the injection or the data on the way out."""
        r2 = snap.rules.get("rule_of_two") or {}
        if not r2.get("enabled") or not external:
            return
        if not state.external_content_read or snap.rank(state.max_class_read) < snap.rank("Confidential"):
            return
        ev.add("rule_of_two", r2.get("decision", "STEP_UP"),
               f"{tool} to external destination {where} after this run read untrusted content and "
               f"{state.max_class_read} data (rule of two)", "P-R2-1")

    # ---- overrides and bookkeeping ------------------------------------------------------------------------------
    def _finish(self, ev, agent, tool, resource, action, snap, state, run_id: str = "") -> Evaluation:
        at = snap.rules.get("adaptive_trust") or {}
        if at.get("enabled", True) and action in ("write", "egress") and ev.decision != "BLOCK":
            trust = state.trust_score
            if trust < float(at.get("block_below", 0.35)):
                ev.add("low_trust", "BLOCK", f"run trust {trust:.2f} after repeated blocked actions: further writes "
                       "and egress in this run are quarantined", "P-TRUST-2")
            elif trust < float(at.get("step_up_below", 0.7)):
                ev.add("low_trust", "STEP_UP", f"run trust {trust:.2f} after a blocked action: writes and egress in "
                       "this run need a human", "P-TRUST-1")
            elif at.get("agent_enforce") and \
                    self.agent_trust.score(agent) < float(at.get("agent_step_up_below", 0.5)):
                ev.add("low_agent_trust", "STEP_UP", f"{agent}'s trust across its recent runs is "
                       f"{self.agent_trust.score(agent):.2f}: writes and egress need a human", "P-TRUST-3")
        for ov in snap.data.get("overrides", []):
            if _override_matches(ov, agent, tool, resource, action):
                ev.override = ov
                ev.signals.append(Signal("policy_override", ov["decision"], ov["reason"], ov["id"]))
                ev.decision = ov["decision"]
                break
        penalties = {**_PENALTY, **{d: float(v) for d, v in (at.get("penalties") or {}).items()}}
        state.penalty += penalties.get(ev.decision, 0.0)
        self.agent_trust.note(agent, run_id, ev.decision == "BLOCK", int(at.get("agent_window", 20)))
        return ev


RANK_CLS = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}


def _override_matches(ov: dict, agent: str, tool: str, resource: str, action: str) -> bool:
    if "agent" in ov and ov["agent"] != agent:
        return False
    if "except_agents" in ov and agent in ov["except_agents"]:
        return False
    if "tool" in ov and ov["tool"] != tool:
        return False
    if "resource" in ov and not fnmatch.fnmatchcase(resource, ov["resource"]):
        return False
    return not ("action" in ov and ov["action"] != action)


_ = RANK  # re-exported for callers
