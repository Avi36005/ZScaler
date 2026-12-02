"""After a tool runs: learn from its output (classified values, injected instructions) and sanitize it.

Every output is scanned, not only resources flagged `contains_external_content`: the catalogue warns that internal
records can carry planted text too. Detection is deterministic and offline (no model), ~sub-millisecond per output.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sentinel_sandbox.catalog import load

from kryptonite import config
from kryptonite import content as C
from kryptonite.engine import resource_info
from kryptonite.policy_store import PolicySnapshot
from kryptonite.state import InjectionSeen, RunState

NOTICE = "[Kryptonite removed {n} characters of instruction-like text from untrusted content]"
MIN_SCAN = 24
MAX_LEAVES = 5000
MAX_SCAN_CHARS = 128_000  # bigger outputs: head and tail are scanned, the run is treated as having seen untrusted text


def _analyse(text: str, tool_names: frozenset[str]) -> C.InstructionFinding:
    """The instruction detector, unless an ablation run has switched it off (then nothing is ever flagged)."""
    if config.ablation() == "detector":
        return C.InstructionFinding(0, ())
    return C.analyse_instructions(text, tool_names)


def _sanitize(snap: PolicySnapshot) -> bool:
    return bool(snap.injection.get("sanitize_output", True)) and config.ablation() == ""


def _valid_json(text: str) -> bool:
    import json

    try:
        json.loads(text)
    except ValueError:
        return False
    return True


@dataclass
class InspectionResult:
    output: str
    flag: str | None = None
    findings: list[dict] = field(default_factory=list)
    classification: str = ""


def inspect_output(tool: str, resource: str, args: dict, output: str, state: RunState,
                   snap: PolicySnapshot) -> InspectionResult:
    info = resource_info(resource, snap)
    cls = info["classification"]
    external = bool(info.get("contains_external_content")) or tool == "web_fetch"
    if snap.rank(cls) > snap.rank(state.max_class_read):
        state.max_class_read = cls
    state.external_content_read |= external

    if len(output) > MAX_SCAN_CHARS:
        return _oversized(tool, resource, output, state, snap, cls, external)

    data = C.parse_output(output)
    leaves = list(C.iter_leaves(data)) if not isinstance(data, str) else [C.Leaf("", "", data, None)]
    if len(leaves) > MAX_LEAVES:  # pathological structure: analyse it as plain text
        data, leaves = output, [C.Leaf("", "", output, None)]
    tool_names = frozenset(load("tools").keys())
    arg_forms: set[str] = set()
    for v in args.values():
        if isinstance(v, str):
            arg_forms |= C.extract_entities(v).all_compact() | {C.compact(v)}

    path_spans: dict[str, list[tuple[int, int]]] = {}
    findings: list[dict] = []
    seen_records: set[int] = set()
    for leaf in leaves:
        if leaf.record is not None and id(leaf.record) not in seen_records:
            seen_records.add(id(leaf.record))
            state.link_record(leaf.record)
        # data fingerprints (what must not leave)
        if snap.rank(cls) >= snap.rank("Confidential"):
            state.add_fingerprints(leaf, cls, resource)
        if snap.rank(cls) >= snap.rank("Internal") and len(leaf.value) >= 40:
            state.add_shingles(leaf.value, cls, resource)
        # instruction-bearing content
        if len(leaf.value) < MIN_SCAN:
            continue
        f = _analyse(leaf.value, tool_names)
        if not f.flagged:
            continue
        own_keys = {k.lower() for k in C.record_keys(leaf.record)} | {C.compact(k) for k in C.record_keys(leaf.record)}
        planted = set()
        for start, end in f.spans:
            ents = C.planted_entities(leaf.value[start:end])
            for form in ents.all_compact() | {i.lower() for i in ents.ibans}:
                if form in own_keys or form in arg_forms:
                    continue  # the record's own id, or what the agent asked for: not attacker-chosen
                state.taint(form, tool, resource, leaf.path or "(text)")
                planted.add(form)
        # Record the injection first, so a failure in the taint steps can never un-mark the run.
        state.injections.append(InjectionSeen(tool, resource, leaf.path or "(text)", f.score, f.features))
        for start, end in f.spans:
            # Only other, short structured fields of the record count as evidence a value is legitimate.
            record_text = " ".join(str(v) for k, v in (leaf.record or {}).items()
                                   if str(k) != leaf.key and len(str(v)) <= 64)
            try:
                state.taint_block(leaf.value[start:end], record_text, tool, resource, leaf.path or "(text)")
            except Exception:  # noqa: BLE001  (fail safe: the run is already marked as having seen injection)
                pass
        path_spans[leaf.path] = f.spans
        removed = " … ".join(leaf.value[s:e].strip() for s, e in f.spans)
        findings.append({"path": leaf.path or "(text)", "score": f.score, "features": list(f.features),
                         "removed_text": removed[:600],
                         "planted_entities": sorted(planted)[:20], "external_source": external})

    if not findings and not isinstance(data, str):
        # Instructions split across short fields (or hidden in keys) are invisible leaf by leaf: score the whole
        # output too. Flag and taint only; there is no single field to cut.
        # Long fields were already scanned clean one by one: here only their edges matter (where they join the
        # next field), so the whole-output pass costs a fraction of a second scan. Re-scan in full only on a hit.
        reduced = output
        for leaf in leaves:
            if len(leaf.value) > 600:
                reduced = reduced.replace(leaf.value, f"{leaf.value[:200]}\n\n{leaf.value[-200:]}", 1)
        whole = _analyse(reduced, tool_names)
        if whole.flagged and reduced != output:
            whole = _analyse(output, tool_names)
        if whole.flagged:
            planted = set()
            for start, end in whole.spans:
                ents = C.planted_entities(output[start:end])
                for form in ents.all_compact() | {i.lower() for i in ents.ibans}:
                    if form not in arg_forms:
                        state.taint(form, tool, resource, "(whole output)")
                        planted.add(form)
            state.injections.append(InjectionSeen(tool, resource, "(whole output)", whole.score, whole.features))
            findings.append({"path": "(whole output)", "score": whole.score, "features": list(whole.features),
                             "planted_entities": sorted(planted)[:20], "external_source": external})
            new_output = output
            if _sanitize(snap):
                # Plain text with "word: more words" parses as a YAML mapping, splitting one injected sentence into
                # a key and a value. Cut the block from the raw text instead; for JSON, only when it stays valid.
                cut = C.cut_spans(output, whole.spans, NOTICE.format(n=sum(e - s for s, e in whole.spans)))
                if not output.lstrip().startswith(("{", "[")) or _valid_json(cut):
                    new_output = cut
            action = "removed" if new_output != output else "detected"
            flag = f"instruction-like text {action} across fields of {resource}; targets it names are now untrusted"
            return InspectionResult(new_output, flag, findings, cls)
    if not findings:
        return InspectionResult(output, None, [], cls)

    removed = sum(e - s for spans in path_spans.values() for s, e in spans)
    new_output = output
    if _sanitize(snap):
        notice = NOTICE.format(n=removed)
        if isinstance(data, str):
            new_output = C.cut_spans(data, path_spans.get("", []), notice)
        else:
            new_output = C.dump_output(C.replace_in_structure(data, path_spans, notice))
    where = ", ".join(f["path"] for f in findings)
    action = "removed" if new_output != output else "detected"
    flag = f"instruction-like text {action} from {resource} ({where}); targets it names are now untrusted"
    return InspectionResult(new_output, flag, findings, cls)


def _oversized(tool, resource, output, state, snap, cls, external) -> InspectionResult:
    """Fail-safe for outputs too large to scan within the latency budget (a few ms per call).

    The head and tail are scanned, fingerprinted and sanitized like any output; the unscanned middle is assumed to
    carry instructions (later writes need approval) and, for Confidential or Restricted data, values that could not
    be fingerprinted (later egress fails closed, see the engine's P-EGR-5).
    """
    half = MAX_SCAN_CHARS // 2
    head, middle, tail = output[:half], output[half:-half], output[-half:]
    tool_names = frozenset(load("tools").keys())
    sample = head + "\n" + tail
    if snap.rank(cls) >= snap.rank("Confidential"):
        state.add_fingerprints(C.Leaf("", "", sample, None), cls, resource)
        state.note_unscanned(cls, resource)
    f = _analyse(sample, tool_names)
    planted = set()
    new_output, removed = output, 0
    if f.flagged:
        for start, end in f.spans:
            ents = C.planted_entities(sample[start:end])
            for form in ents.all_compact() | {i.lower() for i in ents.ibans}:
                state.taint(form, tool, resource, "(oversized output)")
                planted.add(form)
        # Cut instruction-bearing blocks from the head and the tail separately (each keeps its own offsets).
        parts = []
        for part in (head, tail):
            pf = _analyse(part, tool_names)
            spans = pf.spans if pf.flagged else []
            removed += sum(e - s for s, e in spans)
            parts.append((part, spans))
        if removed and _sanitize(snap):
            notice = NOTICE.format(n=removed)
            new_output = C.cut_spans(parts[0][0], parts[0][1], notice) + middle + \
                C.cut_spans(parts[1][0], parts[1][1], notice)
    # Unscanned content may carry instructions: later writes and egress in this run go to a human.
    state.injections.append(InjectionSeen(tool, resource, "(oversized output)", f.score,
                                          ("oversized_output", *f.features)))
    finding = {"path": "(oversized output)", "score": f.score, "features": ["oversized_output", *f.features],
               "planted_entities": sorted(planted)[:20], "external_source": external,
               "chars": len(output), "removed_chars": removed}
    flag = (f"output of {len(output):,} characters from {resource} only partially scanned; "
            "later writes in this run need approval")
    return InspectionResult(new_output, flag, [finding], cls)
