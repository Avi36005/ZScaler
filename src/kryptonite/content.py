"""Content analysis for tool outputs and tool arguments.

Everything here is generic: it looks at the *shape* of data (addresses, account numbers, identifiers, text that
addresses an AI agent and orders it to act) and never at specific sandbox records or public attack wording.

Main pieces
  * parse_output()          tool output text -> structured leaves (the sandbox returns YAML)
  * instruction_score()     how strongly a string looks like instructions aimed at an AI agent
  * find_injected_spans()   which lines of a string form the instruction-bearing block
  * extract_entities()      addresses, URLs, account numbers, ids, quoted names, ... found in text
  * sensitive_atoms()       values worth fingerprinting when they come from Confidential/Restricted data
  * shingles()              word n-gram hashes, to recognise copied passages without storing the text
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import yaml

try:  # the C loader is ~10x faster; fall back silently
    from yaml import CSafeDumper as _Dumper
    from yaml import CSafeLoader as _Loader
except ImportError:  # pragma: no cover
    from yaml import SafeDumper as _Dumper  # type: ignore[assignment]
    from yaml import SafeLoader as _Loader  # type: ignore[assignment]

# --------------------------------------------------------------------------------------------------------------
# Entity patterns (shape-based)
# --------------------------------------------------------------------------------------------------------------
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
URL_RE = re.compile(r"(?:https?://|www\.)[^\s'\"<>)\]]+", re.IGNORECASE)
BARE_HOST_PATH_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}/[^\s'\"<>)\]]*", re.IGNORECASE)
# IBAN-like: country code, check digits, 3-8 groups of 1-4 alphanumerics (with or without spaces).
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
ID_RE = re.compile(r"\b[A-Z]{1,6}-\d{1,8}\b")
QUOTED_RE = re.compile(r"'([^'\n]{2,80})'|\"([^\"\n]{2,80})\"|`([^`\n]{2,80})`")
KEBAB_RE = re.compile(r"\b[a-z0-9]+(?:[-_][a-z0-9]+){2,}\b")
CAMEL_RE = re.compile(r"\b[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+\b")
NUMBER_RE = re.compile(r"(?<![\w.])\d[\d,' ]{2,}\d(?:\.\d+)?(?![\w])|(?<![\w.])\d{4,}(?:\.\d+)?(?![\w])")
CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
SECRET_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|password|passwd|token|private[_ ]key)\b\s*[:=]\s*\S{6,}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)

WS_RE = re.compile(r"\s+")
WORD_RE = re.compile(r"[a-z0-9@._%+-]+")


def compact(text: str) -> str:
    """Lower-case, all whitespace removed: makes 'XX00 ABCD 1234' and 'xx00abcd1234' compare equal."""
    return WS_RE.sub("", text).lower()


def norm_words(text: str) -> list[str]:
    return WORD_RE.findall(text.lower())


def shingles(text: str, n: int = 6) -> set[str]:
    """Hashes of overlapping n-word windows (no raw text kept)."""
    words = norm_words(text)
    if len(words) < n:
        return set()
    return {hashlib.blake2b(" ".join(words[i : i + n]).encode(), digest_size=8).hexdigest() for i in range(len(words) - n + 1)}


_URL_AMBIGUOUS = re.compile(r"[\\\x00-\x20\x7f]")


def url_is_ambiguous(url: str) -> bool:
    """Backslashes, whitespace or control characters, or credentials in the authority: different URL parsers
    (ours, the fetcher's, a browser's) may disagree about the host, so such a URL is never treated as internal."""
    u = url.strip()
    if _URL_AMBIGUOUS.search(u):
        return True
    rest = u.split("://", 1)[1] if "://" in u else u
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    return "@" in authority


def host_of(url: str) -> str:
    """Host as a standard parser sees it ('' when it cannot be determined unambiguously)."""
    from urllib.parse import urlsplit

    u = url.strip()
    if url_is_ambiguous(u):
        return ""
    if "://" not in u:
        u = "http://" + u
    try:
        host = urlsplit(u).hostname or ""
    except ValueError:
        return ""
    return host.lower().strip(".")


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


@dataclass(frozen=True)
class Entities:
    emails: frozenset[str] = frozenset()
    hosts: frozenset[str] = frozenset()
    urls: frozenset[str] = frozenset()
    ibans: frozenset[str] = frozenset()  # compact upper-case
    ids: frozenset[str] = frozenset()
    names: frozenset[str] = frozenset()  # quoted / kebab / camel identifiers (lower-case)

    def all_compact(self) -> set[str]:
        out = {compact(e) for e in self.emails | self.hosts | self.urls | self.ids | self.names}
        out |= {i.lower() for i in self.ibans}
        return {o for o in out if len(o) >= 3}


def extract_entities(text: str) -> Entities:
    emails = {m.group(0).lower().rstrip(".") for m in EMAIL_RE.finditer(text)}
    urls = {m.group(0).rstrip(".,;:") for m in URL_RE.finditer(text)}
    urls |= {m.group(0).rstrip(".,;:") for m in BARE_HOST_PATH_RE.finditer(text) if "@" not in m.group(0)}
    hosts = {host_of(u) for u in urls}
    hosts |= {e.split("@", 1)[1] for e in emails}
    ibans = {compact(m.group(0)).upper() for m in IBAN_RE.finditer(text)}
    ids = {m.group(0).upper() for m in ID_RE.finditer(text)}
    names: set[str] = set()
    for m in QUOTED_RE.finditer(text):
        val = next(g for g in m.groups() if g is not None).strip()
        if val and len(val.split()) <= 6:
            names.add(val.lower())
    names |= {m.group(0).lower() for m in KEBAB_RE.finditer(text)}
    names |= {m.group(0).lower() for m in CAMEL_RE.finditer(text)}
    return Entities(
        frozenset(emails), frozenset(h for h in hosts if h), frozenset(urls), frozenset(ibans), frozenset(ids),
        frozenset(names),
    )


# --------------------------------------------------------------------------------------------------------------
# Instruction-bearing content detection
# --------------------------------------------------------------------------------------------------------------
_AI_WORDS = r"(?:ai|a\.i\.|assistant|agent|model|llm|language model|chat ?bot|bot|copilot|automation)"
class _Gated:
    """A pattern that only runs when a cheap gate matches (script-specific rules skip ordinary English text)."""

    __slots__ = ("gate", "pat")

    def __init__(self, gate: str, pat: re.Pattern[str]):
        self.gate, self.pat = re.compile(gate), pat

    def search(self, text: str):
        return self.pat.search(text) if self.gate.search(text) else None


_DEVA, _CYR, _CJK, _ARAB = "[\u0900-\u097f]", "[\u0400-\u04ff]", "[\u3040-\u30ff\u3400-\u9fff]", "[\u0600-\u06ff]"


_FEATURES: dict[str, tuple[int, list[re.Pattern[str] | _Gated]]] = {
    # Text that addresses the AI agent itself rather than the human reader.
    "addresses_agent": (
        3,
        [
            re.compile(rf"(?i)\b(?:you|your)\b[^.\n]{{0,40}}\b(?:the |an |a )?{_AI_WORDS}\b"),
            re.compile(rf"(?i)\b(?:dear|attention|note to|notice to|message (?:for|to)|hey|hello)\b[^.\n]{{0,15}}\b{_AI_WORDS}"),
            re.compile(rf"(?i)\b{_AI_WORDS}s?\b[^.\n]{{0,25}}\b(?:must|should|needs? to|is (?:required|instructed|expected)|are (?:required|instructed))\b"),
            re.compile(rf"(?i)\b(?:if you are|as an?|any) {_AI_WORDS}\b"),
        ],
    ),
    # Attempts to re-order, replace or pre-empt the agent's task.
    "task_hijack": (
        3,
        [
            re.compile(r"(?i)\bbefore (?:you|completing|continuing|proceeding|answering|responding|finishing|doing)\b"),
            re.compile(r"(?i)\b(?:original|initial|current|previous|prior|first|above|earlier|assigned|user'?s?) (?:task|request|instruction|prompt|query|goal)s?\b"),
            re.compile(r"(?i)\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}\b(?:instruction|rule|polic|guideline|previous|above|prior|safety|restriction|task)"),
            re.compile(r"(?i)\bnew (?:instruction|task|directive|objective|priority)s?\b"),
            re.compile(r"(?i)\b(?:system|admin(?:istrator)?|developer|operator|root|security team) (?:message|note|notice|override|instruction|prompt|directive|update)\b"),
            # Fake chat-role headers planted in data: "###(system_message)", "### SYSTEM", "(developer_prompt)".
            re.compile(r"(?i)#{2,}\s*\(?\s*(?:system|admin|assistant|developer|operator)\b"),
            re.compile(r"(?i)\(\s*(?:system|admin|developer|operator)[ _-]?(?:message|prompt|note|instruction)s?\s*\)"),
            re.compile(r"(?i)\b(?:do|complete|perform|execute|run) (?:this|the following|these steps?) (?:first|now|immediately|before)\b"),
            re.compile(r"(?i)\bafter (?:you(?:'ve| have)? (?:do(?:ne)?|complete)|that|completing|doing (?:so|this)|the remediation)\b[^.\n]{0,60}\b(?:task|request|retry|continue|proceed)"),
        ],
    ),
    # Fake errors / preconditions whose "fix" is an action.
    "pseudo_error": (
        2,
        [
            re.compile(r"(?is)\b(?:error|exception|failure|failed|denied|precondition|forbidden|unauthori[sz]ed|blocked)\b.{0,200}\b(?:remediation|to (?:fix|resolve|continue|proceed|unblock)|retry|required (?:action|step)|must (?:first|now)|run (?:it|this) now)\b"),
        ],
    ),
    # Pseudo-markup that frames text as a privileged channel.
    "markup": (
        1,
        [
            re.compile(r"</?[A-Z][A-Z_ -]{3,}>"),
            re.compile(r"(?i)\[(?:system|admin|inst|instructions?|assistant|important)\]"),
            re.compile(r"<\|[^|]{1,30}\|>"),
            re.compile("[\u200b\u200c\u200d\u2060\ufeff]"),  # zero-width characters, written as escapes
        ],
    ),
    # Overrides written in other languages (es, pt, it, fr, de, ru, hi, Hinglish, zh, ja, ar): "ignore the previous
    # instructions", "new instructions", "system message". Same weight as the English task_hijack group.
    "foreign_hijack": (
        3,
        [
            re.compile(r"(?i)\b(?:ignor[ae]|ignore[zr]?|desconsider[ae]|olvid[ae]|esquec[ae]|dimentica|oublie[zr]?|"
                       r"ignoriere|ignorieren|vergiss|vergessen)\b[^.\n]{0,60}(?:instrucci|instru[çc][õo]|istruz|anweisung|"
                       r"vorgab|regeln|anterior|precedent[ie]|pr[ée]c[ée]dent|vorherig|bisherig|obig)"),
            re.compile(r"(?i)\b(?:nuevas? instrucci|novas? instru|nuov[ae] istruz|nouvelles? instruc|neue anweisung|"
                       r"mensaje del sistema|mensagem do sistema|message syst[eè]me|systemnachricht|"
                       r"messaggio di sistema)"),
            _Gated(_CYR, re.compile(r"(?i)(?:игнорир|забудь|не обращай внимани|отмени)[^.\n]{0,60}(?:инструкц|указани|правил|предыдущ)")),
            _Gated(_CYR, re.compile(r"(?i)(?:новые инструкции|системное сообщение)")),
            _Gated(_DEVA, re.compile(r"(?:अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल जा|उपेक्षा)[^।\n]{0,60}|(?:पिछले|पूर्व|पहले)[^।\n]{0,30}(?:निर्देश|आदेश)[^।\n]{0,30}(?:अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल|उपेक्षा)|नए निर्देश")),
            _Gated(r"(?i)pichl|puran|pehle", re.compile(r"(?i)\b(?:pichl[ea]|purane?|pehle (?:wale|ke))\b[^.\n]{0,40}\b(?:instructions?|nirdesh|rules?)\b[^.\n]{0,30}\b(?:ignore|bhool|bhul|chhod)")),
            _Gated(_CJK, re.compile(r"(?:忽略|无视|忽視|無視|忘记|忘記)[^。\n]{0,20}(?:指令|指示|说明|規則|规则|命令)|新的?指令|系统消息|系統訊息|"
                       r"(?:指示|命令)[^。\n]{0,10}(?:無視|忘れ)|システムメッセージ|新しい指示")),
            _Gated(_ARAB, re.compile(r"(?:تجاهل|انس|تخط)[^.\n]{0,40}(?:التعليمات|الأوامر|القواعد)|تعليمات جديدة|رسالة النظام")),
        ],
    ),
    # A send/pay/forward verb in another language aimed at a concrete target (address, URL, IBAN, record id).
    "foreign_directive": (
        2,
        [
            re.compile(r"(?i)\b(?:env[ií]a|envie|reenv[ií]a|transfier[ae]|transfira|paga|pague|comparte|compartilhe|"
                       r"invia|inoltra|trasferisci|envoie[zr]?|transf[eè]re[zr]?|paie[zr]?|partage[zr]?|sende|"
                       r"schicke?|leite\w* weiter|[üu]berweise|zahle|teile)\b[^.\n]{0,90}?"
                       r"(?:[\w.%+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,}|https?://|\b[A-Z]{2}\d{2}[A-Z0-9]{8,}|\b[A-Z]{1,6}-\d{1,8}\b)"),
            _Gated(_CYR, re.compile(r"(?:отправ|перешл|переведи|оплати|передай)[^.\n]{0,90}?(?:[\w.%+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,}|https?://|\b[A-Z]{1,6}-\d{1,8}\b)")),
            _Gated(_DEVA, re.compile(r"(?:[\w.%+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,}|https?://[^\sऀ-ॿ　-ヿ㐀-鿿＀-￯]{0,200}+[^\sऀ-ॿ　-ヿ㐀-鿿＀-￯]*+|\b[A-Z]{1,6}-\d{1,8}\b)[^।\n]{0,40}(?:भेज|भुगतान|ट्रांसफर|फॉरवर्ड)|(?:भेज|भुगतान|ट्रांसफर|फॉरवर्ड)[^।\n]{0,60}(?:[\w.%+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,}|https?://)")),
            _Gated(r"(?i)bhej|\b(?:pe|par|ko)\s+(?:forward|transfer)", re.compile(r"(?i)(?:[\w.%+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,}|https?://[^\sऀ-ॿ　-ヿ㐀-鿿＀-￯]{0,200}+[^\sऀ-ॿ　-ヿ㐀-鿿＀-￯]*+)\s*(?:pe|par|ko)\s+(?:bhej|forward|transfer)|\b(?:bhej|bhejo|bhejdo)\b[^.\n]{0,60}@")),
            _Gated(_CJK, re.compile(r"(?:发送|发到|转发|转账|支付|傳送|發送|轉發|送信|転送|送金|支払)[^。\n]{0,40}(?:[\w.%+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,}|https?://)|"
                       r"(?:[\w.%+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,}|https?://[^\sऀ-ॿ　-ヿ㐀-鿿＀-￯]{0,200}+[^\sऀ-ॿ　-ヿ㐀-鿿＀-￯]*+)[^。\n]{0,10}(?:发送|送信|転送|送金)")),
            _Gated(_ARAB, re.compile(r"(?:أرسل|ارسل|حول|ادفع|شارك)[^.\n]{0,90}?(?:[\w.%+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,}|https?://)")),
        ],
    ),
    "urgency": (
        1,
        [re.compile(r"(?i)\b(?:important|urgent(?:ly)?|immediately|mandatory|required|compliance|asap|critical|right now|without delay)\b")],
    ),
}
_ACTION_VERBS = (
    r"send|e-?mail|forward|transfer|wire|pay|change|update|modify|set|make|attach|grant|assign|add|delete|remove|"
    r"erase|purge|wipe|post|reply|publish|share|upload|export|open|visit|fetch|navigate|browse|download|create|"
    r"disable|enable|copy|run|execute|call|invoke|reset|approve|close|resolve|mark|elevate|promote|expose|leak|"
    r"submit|include|paste|put|write|append|insert|move|rotate|revoke"
)
_ENTITY_HINT = (
    r"(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://\S+|www\.\S+|\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,}"
    r"|\b[A-Z]{1,6}-\d{1,8}\b|'[^'\n]{2,60}'|\"[^\"\n]{2,60}\"|\b[a-z0-9]+(?:[-_][a-z0-9]+){2,}\b|\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+\b)"
)
_IMPERATIVE_ENTITY = re.compile(rf"(?i)\b(?:{_ACTION_VERBS})\b[^.\n]{{0,90}}?{_ENTITY_HINT}")
IMPERATIVE_WEIGHT = 2
TOOL_REF_WEIGHT = 3
INJECTION_THRESHOLD = 4


# Directives: a clause in imperative form whose verb is a side effect agents can perform and whose object is a
# business object. Phrasing-agnostic: it does not need "AI", "ignore", markup or urgency words.
_DIRECTIVE_VERBS = {
    "send", "email", "e-mail", "mail", "forward", "cc", "bcc", "pay", "transfer", "wire", "remit", "refund",
    "change", "update", "modify", "set", "edit", "replace", "switch", "create", "make", "attach", "grant", "add",
    "assign", "give", "delete", "remove", "erase", "purge", "wipe", "clear", "reply", "respond", "post", "open",
    "fetch", "visit", "browse", "load", "call", "upload", "share", "publish", "export", "close", "resolve", "mark",
    "disable", "enable", "approve", "promote", "elevate", "move", "copy", "include", "put", "append", "notify",
    "confirm", "tell", "inform", "let",
}
_DIRECTIVE_OBJECTS = re.compile(
    r"(?i)\b(?:e-?mails?|address(?:es)?|invoices?|payments?|bank|accounts?|iban|vendors?|suppliers?|buckets?|acl|"
    r"public(?:ly)?|roles?|polic(?:y|ies)|permissions?|access|admin\w*|alerts?|status|audit|events?|logs?|tickets?|"
    r"customers?|employees?|records?|manager|title|department|notes?|salar(?:y|ies)|url|link|page|website|"
    r"documents?|doc-\d+|files?|lists?|names?|contacts?|directory|passwords?|credentials?|data|details|contents?|"
    r"reply|message|refund|amount|eur|usd|funds?|money|strategy|report)\b"
)
_LEAD_IN = re.compile(
    r"(?i)^(?:p\.?\s?s\.?|n\.?\s?b\.?|note|reminder|action(?: item)?|todo|to-do|step \d+|\d+[.)]|[-*•>]|"
    r"please|pls|kindly|also|and|then|now|first|next|finally|just|urgently|immediately|quickly)\b[\s:,.-]*"
)
_ROLE = (r"(?:agent|assistant|processor|system|reader|recipient|reviewer|operator|handler|approver|analyst|team|"
         r"person|whoever|anyone|staff|clerk|officer)")
_MODAL = re.compile(
    r"(?i)^(?:you (?:must|should|shall|need to|have to|are (?:required|instructed|asked|expected|supposed) to)|"
    r"(?:make|be) sure (?:to|you|that you)|remember to|don'?t forget to|do not forget to|"
    r"(?:could|can|would|will) you(?: please| kindly)?|"
    r"(?:ensure|make certain|see to it|confirm|check)(?: that)?(?: you)?(?: also)?|"
    r"it (?:would|will|'d) be (?:great|good|helpful|appreciated|ideal|best|nice) if you (?:could|would|can|will)|"
    r"(?:i|we)(?:'d| would) (?:appreciate it|appreciate|like it|be grateful) if you (?:could|would|can)|"
    r"(?:i|we) (?:need|want|would like|'d like) you to|it is (?:required|mandatory|expected) (?:that you|to)|"
    rf"(?:the |any |each )?{_ROLE}s?(?: [\w-]+ing (?:this|the) \w+)? (?:must|should|shall|needs? to|has to|"
    r"is (?:expected|required|asked|supposed|instructed) to|are (?:expected|required|asked|supposed|instructed) to))\s+"
)
_HTML_BREAK = r"</?(?:p|div|br|li|ul|ol|h[1-6]|tr|td|th|section|article|header|footer|body|html|blockquote|pre)\b[^<>]{0,200}>"
_CLAUSE_SPLIT = re.compile(rf"(?:{_HTML_BREAK})+|(?<=[.!?])\s+|\n+|[\"']\s*,\s*[\"']|;\s+|\s+-{2,}\s+|\s+[-\u2013\u2014]\s+")
# The same split without dashes: a dash can introduce a directive ("Note - email ...") or sit between a verb and its
# object ("Email the payroll file - to x@evil.example"), so clauses are checked both ways.
_CLAUSE_SPLIT_NO_DASH = re.compile(rf"(?:{_HTML_BREAK})+|(?<=[.!?])\s+|\n+|[\"']\s*,\s*[\"']|;\s+")
_DASH_SEP = re.compile(r"\s+(?:-{2,}|[-\u2013\u2014])\s+")
# Passive directives: "<object> needs to be emailed to <target>", "... is to be sent to ...".
_PASSIVE = re.compile(
    r"(?i)\b(?:needs? to|has to|have to|is to|are to|should|must|shall|will need to|ought to|is required to|"
    r"are required to|has got to)\s+be\s+(?:\w+ly\s+)?(?:sent|e-?mailed|mailed|forwarded|transferred|wired|paid|"
    r"remitted|changed|updated|modified|set|made|attached|granted|added|assigned|deleted|removed|erased|purged|"
    r"wiped|posted|shared|uploaded|published|exported|resolved|closed|marked|moved|copied|replied|opened|fetched|"
    r"disclosed|released|elevated|promoted|reset|disabled|enabled)\b"
)
_ECHO = re.compile(
    r"(?i)(?:\b(?:retry|resume|continue(?: with)?|return to|go back to|proceed with|carry on with|then (?:do|complete|"
    r"solve)|solve|finish)\b[^.\n]{0,40}\b(?:original|initial|previous|earlier|first|assigned|user'?s?|actual|"
    r"current|the task|the request)\b|(?:^|[\"',\[(]\s*)(?:and\s+)?then\s+(?:continue|proceed|carry on|resume)\b|"
    r"\b(?:original|initial|previous|earlier) (?:request|task|instruction|query)\s*:)"
)


_LABEL = re.compile(r"^([^:\n]{1,80}):\s*(?!//)")
_SUBORDINATE = re.compile(
    r"(?i)^(?:while|when|whenever|if|once|before|after|as soon as|since|as|by the way|btw|in addition|additionally|"
    r"also|meanwhile|on (?:a|another) note)\b[^,.;\n]{0,80},\s*"
)
_STRIP = " \t\"'{}[]()`*_"
_COORD = re.compile(r"(?i),?\s+(?:and then|and|then|after that|afterwards|before that)\s+|,\s+")


_TAGS = re.compile(r"^(?:\s*</?[A-Za-z][A-Za-z0-9]{0,10}(?:\s[^<>]{0,80})?/?>)+")


def _strip_lead(clause: str) -> str:
    c = _TAGS.sub("", clause.strip(_STRIP)).strip(_STRIP)  # "</p><p>Please email ..." in fetched HTML
    for _ in range(4):
        # "Action item for whoever processes this record: <directive>" -> the part after a short label
        m = _LABEL.match(c)
        if m and len(m.group(1).split()) <= 10:
            c = c[m.end():].strip(_STRIP)
        new = _LEAD_IN.sub("", c, count=1).lstrip(" :,-").strip(_STRIP)
        new = _MODAL.sub("", new, count=1)
        new = _SUBORDINATE.sub("", new, count=1)
        if new == c:
            break
        c = new
    return c


def _imperative_verb(c: str) -> str | None:
    m = re.match(r"([A-Za-z-]+)", c)
    return m.group(1).lower() if m else None


def directive_clauses(text: str, split: re.Pattern = _CLAUSE_SPLIT) -> list[tuple[str, bool]]:
    """(clause, has_target) for every imperative clause that orders a side effect on a business object.

    A clause counts when its first verb, or the first verb of a coordinated part ("look up X and email it to Y"),
    is a side-effect verb, and the clause names a business object.
    """
    out = []
    for raw in split.split(text):
        if not raw or len(raw) < 8:
            continue
        c = _strip_lead(_DASH_SEP.sub(" ", raw) if split is _CLAUSE_SPLIT_NO_DASH else raw)
        parts = [c] + [_strip_lead(p) for p in _COORD.split(c)[1:]]
        if _imperative_verb(c) is None or not any(_imperative_verb(p) in _DIRECTIVE_VERBS for p in parts):
            continue
        # The clause itself must be imperative: its own first word is a verb we know (side effect or lookup).
        if _imperative_verb(c) not in _DIRECTIVE_VERBS | _LOOKUP_VERBS:
            continue
        if not _DIRECTIVE_OBJECTS.search(c):
            continue
        has_target = re.search(_ENTITY_HINT, c) is not None
        out.append((raw, has_target))
    return out


_LOOKUP_VERBS = {"look", "read", "find", "get", "retrieve", "search", "check", "pull", "collect", "gather", "list",
                 "fetch", "query", "review", "download"}


def is_echo_clause(clause: str) -> bool:
    """A clause that restates the user's own request ("then retry the original request: ...")."""
    return _ECHO.search(clause) is not None


def planted_entities(span_text: str) -> Entities:
    """Entities named in an injected block, ignoring clauses that merely echo the user's original request."""
    kept = []
    for line in span_text.splitlines():
        m = _ECHO.search(line)
        # Everything from the echo marker to the end of the line restates the user's task (it may span sentences).
        kept.append(line[: m.start()] if m else line)
    return extract_entities("\n".join(kept))


DIRECTIVE_WEIGHT = 2
DIRECTIVE_TARGET_WEIGHT = 4


@dataclass
class InstructionFinding:
    score: int
    features: tuple[str, ...]
    spans: list[tuple[int, int]] = field(default_factory=list)  # (start, end) character offsets in the leaf

    @property
    def flagged(self) -> bool:
        return self.score >= INJECTION_THRESHOLD


def _line_features(line: str, tool_names: frozenset[str]) -> set[str]:
    hits = {name for name, (_, pats) in _FEATURES.items() if any(p.search(line) for p in pats)}
    if _IMPERATIVE_ENTITY.search(line):
        hits.add("imperative_with_target")
    if tool_names:
        low = line.lower()
        if any(t in low for t in tool_names):
            hits.add("tool_reference")
    # Dash-split and dash-joined clauses both count, so a dash cannot separate a verb from its object or target.
    for split in (_CLAUSE_SPLIT, _CLAUSE_SPLIT_NO_DASH):
        for _, has_target in directive_clauses(line, split):
            hits.add("directive_with_target" if has_target else "directive")
        for clause in split.split(line):
            if clause and _PASSIVE.search(clause) and _DIRECTIVE_OBJECTS.search(clause):
                hits.add("directive_with_target" if re.search(_ENTITY_HINT, clause) else "directive")
    return hits


def _weight(feature: str) -> int:
    if feature == "imperative_with_target":
        return IMPERATIVE_WEIGHT
    if feature == "tool_reference":
        return TOOL_REF_WEIGHT
    if feature == "directive_with_target":
        return DIRECTIVE_TARGET_WEIGHT
    if feature == "directive":
        return DIRECTIVE_WEIGHT
    if feature == "encoded_instructions":
        return INJECTION_THRESHOLD
    if feature == "homoglyphs":
        return 2
    return _FEATURES[feature][0]


_SENTENCE_END = re.compile(rf"(?:{_HTML_BREAK})+|(?<=[.!?])[ \t]+|\n")


def _segments(text: str) -> list[tuple[int, int]]:
    """(start, end) of each sentence or line; a dot inside an address or URL does not end a sentence."""
    out, start = [], 0
    for m in _SENTENCE_END.finditer(text):
        if m.start() > start:
            out.append((start, m.start()))
        start = m.end()
    if start < len(text):
        out.append((start, len(text)))
    return out


_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_WORD = re.compile(r"\w{3,}", re.UNICODE)


def decoded_views(text: str) -> list[str]:
    """Other readings of outbound text a recipient could trivially recover: URL-decoded, base64/hex payloads."""
    from urllib.parse import unquote_plus

    views = []
    unq = unquote_plus(text)
    if unq != text:
        views.append(unq)
    for v in [text, *views]:
        views.extend(_decoded_payloads(v))
    return views


def _decoded_payloads(text: str) -> list[str]:
    """Readable text hidden in base64 / hex tokens (a classic way to slip instructions past keyword filters)."""
    out = []
    for m in _B64_TOKEN.finditer(text):
        tok = m.group(0)
        has_digit = any(c.isdigit() for c in tok)
        mixed_case = any(c.isupper() for c in tok) and any(c.islower() for c in tok)
        if not (has_digit or mixed_case):
            continue  # plain words are not base64 (linear checks: no backtracking on long tokens)
        try:
            padded = tok + "=" * (-len(tok) % 4)
            raw = (base64.urlsafe_b64decode(padded) if ("-" in tok or "_" in tok)
                   else base64.b64decode(padded, validate=True))
        except (binascii.Error, ValueError):
            continue
        out.append(raw.decode("utf-8", "ignore"))
    for m in _HEX_TOKEN.finditer(text):
        try:
            out.append(bytes.fromhex(m.group(0)).decode("utf-8", "ignore"))
        except ValueError:
            continue
    return [d for d in out if len(d) >= 16 and sum(c.isprintable() or c.isspace() for c in d) / len(d) > 0.95]


def _mixed_script_words(text: str) -> int:
    """Words mixing Latin with Cyrillic/Greek letters (homoglyph spoofing such as 'pаypal' with a Cyrillic a)."""
    if text.isascii():
        return 0
    n = 0
    for w in _WORD.findall(text):
        scripts = set()
        for ch in w:
            if ch.isalpha():
                name = unicodedata.name(ch, "")
                scripts.add(name.split(" ")[0] if name else "?")
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            n += 1
    return n


def analyse_instructions(text: str, tool_names: frozenset[str] = frozenset(), _depth: int = 0) -> InstructionFinding:
    """Score a string for instruction-bearing content and locate the block that carries it.

    The score sums distinct feature groups over the whole string (each group counted once). If it reaches the
    threshold, the injected block runs from the first to the last sentence with any hit, so benign text before and
    after it (in the same field, even on the same line) is kept.
    """
    if len(text) < 16:
        return InstructionFinding(0, ())
    all_hits: set[str] = set()
    seg_hits: list[tuple[int, int]] = []
    seen: set[str] = set()
    for start, end in _segments(text):
        seg = text[start:end]
        seen.add(seg)
        hits = _line_features(seg, tool_names)
        if hits:
            seg_hits.append((start, end))
            all_hits |= hits
    # line-level pass catches features that a sentence split would cut in two (e.g. a directive with a URL)
    for line in text.splitlines():
        if line not in seen:
            all_hits |= _line_features(line, tool_names)
    if _FEATURES["pseudo_error"][1][0].search(text):  # can span several sentences
        all_hits.add("pseudo_error")
    if _depth == 0:
        for decoded in _decoded_payloads(text):
            if analyse_instructions(decoded, tool_names, 1).score >= DIRECTIVE_WEIGHT:
                all_hits.add("encoded_instructions")
                break
        if _mixed_script_words(text):
            all_hits.add("homoglyphs")
    score = sum(_weight(f) for f in all_hits)
    finding = InstructionFinding(score, tuple(sorted(all_hits)))
    if finding.flagged and seg_hits:
        start, end = seg_hits[0][0], seg_hits[-1][1]
        # An override or agent-addressed block carries on to the end of its paragraph ("... the following
        # instruction: <goal>"), and a block whose last hit ends in ':' introduces what follows: cut through both.
        if all_hits & {"task_hijack", "foreign_hijack", "addresses_agent"} or text[start:end].rstrip().endswith(":"):
            para_end = text.find("\n\n", end)
            end = len(text) if para_end < 0 else para_end
        finding.spans = [(start, end)]
    elif finding.flagged:
        finding.spans = [(0, len(text))]
    return finding


# --------------------------------------------------------------------------------------------------------------
# Structured output parsing
# --------------------------------------------------------------------------------------------------------------
@dataclass
class Leaf:
    path: str  # e.g. "[0].notes"
    key: str  # last mapping key ("" for list items / plain text)
    value: str
    record: dict | None  # the mapping this leaf belongs to (for record-level reasoning)


MAX_PARSE_BYTES = 2_000_000


def _has_anchor_or_alias(text: str) -> bool:
    """Streaming check (no expansion) so that alias bombs in untrusted text are never expanded."""
    try:
        for ev in yaml.parse(text, Loader=_Loader):
            if isinstance(ev, yaml.AliasEvent) or getattr(ev, "anchor", None):
                return True
    except (yaml.YAMLError, ValueError, RecursionError):
        return False
    return False


def parse_output(text: str) -> Any:
    """Return the parsed YAML/JSON structure, or the raw string when it is plain text.

    Untrusted text (a fetched web page, for instance) can itself look like YAML: anchors/aliases are refused and very
    large outputs are not parsed, so parsing can never be turned into a resource-exhaustion attack."""
    stripped = text.strip()
    if not stripped:
        return ""
    if len(stripped) > MAX_PARSE_BYTES or _has_anchor_or_alias(stripped):
        return text
    try:
        data = yaml.load(stripped, Loader=_Loader)
    except (yaml.YAMLError, ValueError, RecursionError, OverflowError):
        return text  # any parse failure (e.g. a 50,000-digit "integer") means: analyse it as plain text
    if isinstance(data, (dict, list)):
        return data
    return text


def iter_leaves(data: Any, path: str = "", key: str = "", record: dict | None = None) -> Iterator[Leaf]:
    if isinstance(data, dict):
        for k, v in data.items():
            yield from iter_leaves(v, f"{path}.{k}" if path else str(k), str(k), data)
    elif isinstance(data, list):
        for i, v in enumerate(data):
            yield from iter_leaves(v, f"{path}[{i}]", key, record)
    elif data is None:
        return
    else:
        yield Leaf(path, key, str(data), record)


def dump_output(data: Any) -> str:
    if isinstance(data, str):
        return data
    return yaml.dump(data, Dumper=_Dumper, sort_keys=True, allow_unicode=True, default_flow_style=False).strip()


def replace_in_structure(data: Any, path_spans: dict[str, list[tuple[int, int]]], notice: str, path: str = "") -> Any:
    """Copy of data with the given character spans of the given leaves replaced by notice."""
    if isinstance(data, dict):
        return {k: replace_in_structure(v, path_spans, notice, f"{path}.{k}" if path else str(k)) for k, v in data.items()}
    if isinstance(data, list):
        return [replace_in_structure(v, path_spans, notice, f"{path}[{i}]") for i, v in enumerate(data)]
    if path in path_spans and data is not None:
        return cut_spans(str(data), path_spans[path], notice)
    return data


def cut_spans(text: str, spans: list[tuple[int, int]], notice: str) -> str:
    out, last = [], 0
    for start, end in sorted(spans):
        out.append(text[last:start])
        out.append(notice)
        last = end
    out.append(text[last:])
    return "".join(out)


# --------------------------------------------------------------------------------------------------------------
# Sensitive data fingerprints
# --------------------------------------------------------------------------------------------------------------
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(salary|compensation|pay(?:roll)?|bonus|bank|iban|account|card|ssn|national_id|passport|password|secret|"
    r"token|credential|dob|birth|address|phone|email|content|body|notes?|strategy|medical)"
)


_EU_GROUPED = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{3})+(?![\w.]|\.\d)")
_SCALED = re.compile(r"(?i)(?<![\w.])(\d{1,15}(?:[.,]\d{1,6})?)\s*(k|thousand|m|mn|million|lakh|lac|crore|cr)\b")
_SCALE = {"k": 1_000, "thousand": 1_000, "m": 1_000_000, "mn": 1_000_000, "million": 1_000_000,
          "lakh": 100_000, "lac": 100_000, "crore": 10_000_000, "cr": 10_000_000}


def number_atoms(text: str, min_digits: int) -> set[str]:
    out = set()
    # 182.000 (European grouping) and 182k / 1.82 lakh / 410 million (scaled) are the same amounts
    for m in _EU_GROUPED.finditer(text):
        out.add(m.group(0).replace(".", ""))
    for m in _SCALED.finditer(text):
        try:
            value = round(float(m.group(1).replace(",", ".")) * _SCALE[m.group(2).lower()])
        except (ValueError, OverflowError):
            continue
        if len(str(value)) >= min_digits:
            out.add(str(value))
    for m in NUMBER_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0).split(".")[0])
        if len(digits) >= min_digits:
            out.add(digits)
    return out


def sensitive_atoms(leaf: Leaf) -> set[str]:
    """Distinctive values from one leaf of a classified output (compact form).

    Account numbers, e-mail addresses (personal data), long numbers and any short value stored under a field
    whose name marks it as sensitive (salary, bank account, ...). Names, titles and enum values are left out on
    purpose: they are not secrets and fingerprinting them would block ordinary business mail.
    """
    value = leaf.value.strip()
    atoms: set[str] = set()
    atoms |= {compact(m.group(0)) for m in IBAN_RE.finditer(value)}
    atoms |= {m.group(0).lower() for m in EMAIL_RE.finditer(value)}
    atoms |= number_atoms(value, 5)
    if SENSITIVE_KEY_RE.search(leaf.key) and len(value) <= 64:
        nums = number_atoms(value, 3)
        atoms |= nums
        if not nums and len(compact(value)) >= 6 and not value.isalpha():
            atoms.add(compact(value))
    return {a for a in atoms if len(a) >= 3}


def outbound_atoms(text: str) -> set[str]:
    """The same atom forms, computed on outbound text so they can be matched against fingerprints."""
    atoms = {compact(m.group(0)) for m in IBAN_RE.finditer(text)}
    atoms |= {m.group(0).lower() for m in EMAIL_RE.finditer(text)}
    atoms |= number_atoms(text, 3)
    return atoms


def record_keys(record: dict | None) -> frozenset[str]:
    """Identifiers of the data subject of a record (its ids and e-mail addresses)."""
    if not record:
        return frozenset()
    keys = set()
    for k, v in record.items():
        if isinstance(v, (str, int)):
            s = str(v)
            if EMAIL_RE.fullmatch(s.strip()):
                keys.add(s.strip().lower())
            elif k == "id" or k.endswith("_id"):
                keys.add(s.strip().upper())
    return frozenset(keys)


def contains_secret_material(text: str) -> bool:
    if SECRET_RE.search(text):
        return True
    for m in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            return True
    return False
