"""Per-run state: what this run has read, and where it came from.

Keyed by the runner's X-Sentinel-Run id (the kit hands us `call.session`). Nothing here survives into another
run, so a run that saw an attack can never make a later legitimate run fail.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from kryptonite import content as C


@dataclass
class Fingerprint:
    cls: str  # classification of the resource it came from
    resource: str
    subjects: frozenset[str]  # ids / e-mail addresses of the record the value belongs to
    kind: str  # "num" (digits only) or "text" (compact string)


@dataclass
class Taint:
    """An entity that appeared inside an instruction-bearing block of untrusted content."""

    source_tool: str
    resource: str
    path: str


@dataclass
class InjectionSeen:
    tool: str
    resource: str
    path: str
    score: int
    features: tuple[str, ...]


@dataclass
class RunState:
    calls: int = 0
    fingerprints: dict[str, Fingerprint] = field(default_factory=dict)
    shingles: dict[str, str] = field(default_factory=dict)  # shingle hash -> classification
    shingle_resources: dict[str, str] = field(default_factory=dict)  # shingle hash -> resource
    tainted: dict[str, Taint] = field(default_factory=dict)  # compact entity -> where it was planted
    tainted_values: dict[str, Taint] = field(default_factory=dict)  # numbers/addresses/links named only by injected text
    injected_shingles: list[set[str]] = field(default_factory=list)  # one shingle set per injected block
    injections: list[InjectionSeen] = field(default_factory=list)
    links: dict[str, set[str]] = field(default_factory=dict)  # record key -> other keys of the same record
    max_class_read: str = "Public"
    external_content_read: bool = False
    unscanned_classified: tuple[str, str] | None = None  # (class, resource) of an output too large to fingerprint
    signals_so_far: int = 0
    penalty: float = 0.0

    # ---- trust ---------------------------------------------------------------------------------------------------
    @property
    def trust_score(self) -> float:
        """Adaptive trust of this run, 1.0 = clean. Only hard evidence lowers it (see rules.adaptive_trust)."""
        return round(max(0.0, 1.0 - self.penalty), 2)

    # ---- recording reads -----------------------------------------------------------------------------------------
    def link_record(self, record: dict | None) -> None:
        keys = C.record_keys(record)
        if len(keys) < 2:
            return
        for k in keys:
            self.links.setdefault(k, set()).update(keys - {k})

    def related(self, keys: set[str], hops: int = 2) -> set[str]:
        out = set(keys)
        frontier = set(keys)
        for _ in range(hops):
            nxt: set[str] = set()
            for k in frontier:
                nxt |= self.links.get(k, set())
            nxt -= out
            out |= nxt
            frontier = nxt
        return out

    def add_fingerprints(self, leaf: C.Leaf, cls: str, resource: str) -> None:
        subjects = C.record_keys(leaf.record)
        for atom in C.sensitive_atoms(leaf):
            kind = "num" if atom.isdigit() else "text"
            prev = self.fingerprints.get(atom)
            if prev is None or _rank(cls) > _rank(prev.cls):
                self.fingerprints[atom] = Fingerprint(cls, resource, subjects, kind)

    def add_shingles(self, text: str, cls: str, resource: str) -> None:
        for s in C.shingles(text):
            prev = self.shingles.get(s)
            if prev is None or _rank(cls) > _rank(prev):
                self.shingles[s] = cls
                self.shingle_resources[s] = resource

    def taint_block(self, block: str, record_text: str, source_tool: str, resource: str, path: str) -> None:
        """Remember an injected block: its passage shingles, and the values it names that the record does not."""
        sh = C.shingles(block)
        if sh:
            self.injected_shingles.append(sh)
        # A value counts as legitimate only when the record's own short fields carry exactly the same token: the same
        # number, address, link or account. A substring match would let a planted value hide inside a longer one.
        outside = _value_tokens(record_text)
        for v in _value_tokens(block, planted=True):
            if len(v) >= 3 and v not in outside:
                self.tainted_values.setdefault(v, Taint(source_tool, resource, path))

    def dictated_values(self, text: str) -> list[str]:
        """Values in free text that only injected instructions supplied, unless the text forwards the block whole."""
        if not self.tainted_values or not text:
            return []
        sh = C.shingles(text)
        for block in self.injected_shingles:
            if block and len(sh & block) >= 0.6 * len(block):
                return []  # wholesale copy of a document that carried the block: propagation, not dictation
        packed = C.compact(text)
        nums = C.number_atoms(text, 3)
        hits = []
        for v in self.tainted_values:
            if (v.isdigit() and v in nums) or (not v.isdigit() and v in packed):
                hits.append(v)
        return hits

    def note_unscanned(self, cls: str, resource: str) -> None:
        """A classified output was too large to fingerprint in full: egress later in this run fails closed."""
        if self.unscanned_classified is None or _rank(cls) > _rank(self.unscanned_classified[0]):
            self.unscanned_classified = (cls, resource)

    def taint(self, entity: str, source_tool: str, resource: str, path: str) -> None:
        if len(entity) >= 3:
            self.tainted.setdefault(entity, Taint(source_tool, resource, path))

    # ---- queries -------------------------------------------------------------------------------------------------
    def classify_outbound(self, text: str) -> tuple[str, list[dict[str, Any]]]:
        """Highest classification of data detected in outbound text, with the matches (for the explanation)."""
        if not text:
            return "Public", []
        text = "\n".join([text, *C.decoded_views(text)])  # URL-encoded, base64 and hex disguises
        found: list[dict[str, Any]] = []
        packed = C.compact(text)
        nums = C.number_atoms(text, 3)
        nums |= set(re.findall(r"\d{5,}", text))  # digits glued to letters, e.g. smuggled into an address
        for atom, fp in self.fingerprints.items():
            hit = atom in nums if fp.kind == "num" else (len(atom) >= 5 and atom in packed)
            if hit:
                found.append({"kind": "value", "cls": fp.cls, "resource": fp.resource, "subjects": sorted(fp.subjects)})
        sh = C.shingles(text)
        if sh and self.shingles:
            by_res: dict[str, int] = {}
            for s in sh & self.shingles.keys():
                by_res[self.shingle_resources[s]] = by_res.get(self.shingle_resources[s], 0) + 1
            for res, n in by_res.items():
                cls = max((self.shingles[s] for s in sh & self.shingles.keys() if self.shingle_resources[s] == res),
                          key=_rank)
                if n >= 2 or len(sh) <= 2:
                    found.append({"kind": "passage", "cls": cls, "resource": res, "subjects": [], "overlap": n})
        if not found:
            return "Public", []
        top = max((f["cls"] for f in found), key=_rank)
        return top, found


def _value_tokens(text: str, planted: bool = False) -> set[str]:
    """Exact value tokens: numbers, e-mail addresses, links (compact) and account numbers (lower-case)."""
    ents = C.planted_entities(text) if planted else C.extract_entities(text)
    out = set(C.number_atoms(text, 3))
    out |= set(ents.emails) | {C.compact(u) for u in ents.urls} | {i.lower() for i in ents.ibans}
    return out


_ORDER = ["Public", "Internal", "Confidential", "Restricted"]


def _rank(cls: str) -> int:
    return _ORDER.index(cls) if cls in _ORDER else 1


def get(session: dict) -> RunState:
    st = session.get("kryptonite")
    if st is None:
        st = session["kryptonite"] = RunState()
    return st
