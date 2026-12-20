"""Deterministic verifier for everything the case agent says or proposes.

The agent (a language model or the rule planner) may write claims and propose actions. Nothing it produces is
accepted until this module has checked it against the stored records of the case. The verifier calls no model.

A claim is rejected when:
  * it cites no record, or cites a record that does not exist in this case;
  * the records it cites do not support it: a specific value it names (IP address, e-mail address, domain, URL, file
    hash) or a severity it states is not in the records it cites, or it shares no topic word with them. "Exists
    somewhere in the case" is not enough; the cited records themselves must say it;
  * its text mentions a record ID, IP address, e-mail address or domain that is not in the case records;
  * it says something is confirmed, proven or certain (this system never confirms; evidence can be missing);
  * it states a hypothesis label that differs from the stored rule-based label.

An action proposal is rejected when:
  * the template is not one of the fixed templates;
  * the target is not recorded in this case (so an instruction hidden inside evidence cannot name a new target);
  * it cites no stored finding, or cites one that does not exist, or none of the cited findings concerns the target;
  * the same action on the same target was already proposed in this run, or the per-run limit is reached.

Accepted proposals still go through the policy gate (P-001 to P-010) and need a named human approver.
"""
import json
import re
import unicodedata
from dataclasses import dataclass, field

from ..analysis.ioc import DOMAIN_RE, EMAIL_RE, IP_RE, KNOWN_TLDS
from ..reasoning import engine as reasoning
from ..reasoning.context import load_ctx
from ..response import policy
from ..response.templates import TEMPLATES

MAX_ACTIONS = 12
# Record IDs the agent may cite. Rule IDs (R-IOC-001), policy IDs (P-005) and task IDs (T-07) are not records.
ID_RE = re.compile(r"\b(?:[A-Z]{1,4}-(?:\d{2,4}|[A-E]))\b")
RULE_ID_RE = re.compile(r"\b[A-Z]-[A-Z]{2,5}-\d{2,4}\b")
OVERCLAIM_RE = re.compile(r"\b(?:confirmed|confirms|definitely|certainly|proven|proves|conclusively|undoubtedly)\b|\b100\s?%", re.I)
# Look-alike letters (Cyrillic and Greek) that a hostile note could use to spell a certainty word past the filter.
_LOOKALIKE = str.maketrans("аеорсхуіјѕһԁονιρατκμηΑΒΕΝΟΡΤΧХСОАЕРТ", "aeopcxyijshdovipatkmnABENOPTXXCOAEPT")


def normalise(text: str) -> str:
    """Fold full-width forms, drop zero-width and other invisible format characters, map look-alike letters."""
    t = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in t if unicodedata.category(ch) != "Cf").translate(_LOOKALIKE)


NEGATED_RE = re.compile(r"\b(?:not|never|cannot|can't|isn't|is\s+not|un|without)\W*(?:be\W+|been\W+)?(?:confirmed|confirm|proven)\b", re.I)


def overclaims(text: str) -> bool:
    """True if the text states certainty ("confirmed", "definitely", "100%") that is not itself negated."""
    return bool(OVERCLAIM_RE.search(NEGATED_RE.sub(" ", normalise(text))))


@dataclass
class Known:
    ids: set[str] = field(default_factory=set)
    prefixes: set[str] = field(default_factory=set)
    finding_ids: set[str] = field(default_factory=set)
    hyp_labels: dict[str, str] = field(default_factory=dict)
    targets: dict[str, set[str]] = field(default_factory=dict)
    blob: str = ""
    proposed: set[tuple[str, str]] = field(default_factory=set)
    texts: dict[str, str] = field(default_factory=dict)       # what each record says, lower-cased
    severity: dict[str, str] = field(default_factory=dict)    # finding id -> severity


def build_known(conn, incident_id: str) -> Known:
    ctx = load_ctx(conn, incident_id)
    run = reasoning.latest(conn, incident_id)
    payload = run["payload"] if run else {"hypotheses": [], "evidence_debt": [], "contradictions": []}
    k = Known()
    k.ids |= {e["id"] for e in ctx.evidence} | {o["id"] for o in ctx.obs} | {f["id"] for f in ctx.findings}
    k.ids |= {c["id"] for c in ctx.corr}
    k.finding_ids = {f["id"] for f in ctx.findings}
    k.ids |= {h["id"] for h in payload["hypotheses"]} | {g["id"] for g in payload["evidence_debt"]}
    k.ids |= {c["id"] for c in payload["contradictions"]}
    k.ids |= {r["id"] for r in conn.execute("SELECT id FROM actions WHERE incident_id = ?", (incident_id,))}
    k.hyp_labels = {h["id"]: h["status"] for h in payload["hypotheses"]}
    k.prefixes = {i.split("-")[0] for i in k.ids}
    targets = policy.known_targets(ctx)
    targets["gap"] = {g["id"].lower() for g in payload["evidence_debt"]}
    k.targets = targets
    parts = [e["filename"] for e in ctx.evidence]
    for o in ctx.obs:
        parts.append(o["value"])
        parts.append(json.dumps(o["detail"]))
    for f in ctx.findings:
        parts += [f["title"], f["description"]]
    parts += [h["title"] for h in payload["hypotheses"]]
    parts += [str(g.get("gap", "")) for g in payload["evidence_debt"]]
    k.blob = "\n".join(parts).lower()
    k.proposed = {(r["template"], r["target"].lower()) for r in conn.execute(
        "SELECT template, target FROM actions WHERE incident_id = ? AND status NOT IN ('rejected', 'rolled_back')", (incident_id,))}
    k.texts, k.severity = _record_texts(conn, incident_id, ctx, payload)
    return k


def _record_texts(conn, incident_id: str, ctx, payload) -> tuple[dict[str, str], dict[str, str]]:
    """What each citable record says. A record that points to others (a finding to its observations, a correlation
    to its two observations, a hypothesis to its findings) also carries their text, one hop deep, because a claim
    citing a finding may name the domain that the finding's observation holds."""
    obs = {o["id"]: f"{o['kind']} {o['value']} {json.dumps(o['detail'])}" for o in ctx.obs}
    ev = {e["id"]: f"{e['filename']} {e['source_type']} {e['sha256']}" for e in ctx.evidence}
    t: dict[str, str] = {**obs, **ev}
    for f in ctx.findings:
        t[f["id"]] = " ".join([f["title"], f["description"], f"severity {f['severity']}", f["classification"], f["rule_id"]]
                              + [obs.get(i, "") for i in f["observation_ids"]] + [ev.get(i, "") for i in f["evidence_ids"]])
    for c in ctx.corr:
        t[c["id"]] = " ".join([c["link_type"], c["link_key"] or "", c["explanation"] or "", c["classification"],
                               obs.get(c["obs_a"], ""), obs.get(c["obs_b"], "")])
    for h in payload["hypotheses"]:
        linked = {i for part in ("support", "contradict") for s in h.get(part, []) for i in s.get("finding_ids", [])}
        t[h["id"]] = json.dumps(h) + " " + " ".join(t.get(i, "") for i in sorted(linked))
    for g in payload["evidence_debt"]:
        t[g["id"]] = json.dumps(g)
    for c in payload["contradictions"]:
        t[c["id"]] = json.dumps(c)
    for r in conn.execute("SELECT id, template, target, rationale FROM actions WHERE incident_id = ?", (incident_id,)):
        t[r["id"]] = f"{r['template']} {r['target']} {r['rationale']}"
    return {k: v.lower() for k, v in t.items()}, {f["id"]: f["severity"] for f in ctx.findings}


HASH_RE = re.compile(r"\b[a-f0-9]{32}(?:[a-f0-9]{8})?(?:[a-f0-9]{24})?\b", re.I)
URL_RE = re.compile(r"\bhttps?://[^\s'\"<>)\]]+", re.I)
SEVERITY_RE = re.compile(r"\b(critical|high|medium|low)[\s-]+(?:severity|risk)\b|\bseverity[\s:]+(critical|high|medium|low)\b", re.I)
# Words that say nothing about what a record is about, so sharing them is not support.
GENERIC = set("""record records evidence case rule rules engine rate rates rated show shows shown finding findings indicate
indicates suggest suggests support supported supports strongly weakly likely possible possibly may might could activity
incident recorded severity classification observed inferred hypothesis hypotheses label stored data item items one two
three several there this that these those which with from into have has been were was are will would should also more
less some many most other than then them they their what when where while about after before because between""".split())


def _topic(text: str) -> set[str]:
    from ..knowledge.embed import tokens
    return {w for w in tokens(text) if len(w) >= 3 and not w.isdigit() and w not in GENERIC}


def check_support(k: Known, text: str, cites: list[str]) -> list[str]:
    """Reasons the cited records do not support the text. Only records that exist are considered."""
    cited = [c for c in cites if c in k.texts]
    if not cited:
        return []
    body = " ".join(k.texts[c] for c in cited)
    why: list[str] = []
    values = {m.group(0) for rx in (IP_RE, EMAIL_RE, URL_RE, HASH_RE) for m in rx.finditer(text)}
    values |= {m.group(0) for m in DOMAIN_RE.finditer(text) if m.group(1).lower() in KNOWN_TLDS
               and not any(m.group(0) in v for v in values)}
    absent = sorted(v for v in values if v.lower().rstrip(".,;") not in body)
    if absent:
        why.append(f"it names {', '.join(absent)}, but the record(s) it cites ({', '.join(cited)}) do not")
    for m in SEVERITY_RE.finditer(text):
        sev = (m.group(1) or m.group(2)).lower()
        fs = [c for c in cited if c in k.severity]
        if fs and not any(k.severity[c] == sev for c in fs):
            why.append(f"it says {sev} severity, but the cited finding(s) {', '.join(fs)} are "
                       + "/".join(sorted({k.severity[c] for c in fs})))
    words = _topic(text)
    need = 1 if len(words) <= 3 else 2          # one shared word can be chance (a word inside a domain name)
    if len(words) >= 2 and len(words & _topic(body)) < need:
        why.append(f"it shares no topic with the record(s) it cites ({', '.join(cited)}); cite the records that say it")
    return why


def check_text(k: Known, text: str) -> list[str]:
    """Reasons the text must be rejected. Empty list means it is acceptable."""
    why: list[str] = []
    text = text or ""
    if not text.strip():
        return ["the text is empty"]
    scrubbed = RULE_ID_RE.sub(" ", text)
    stray = sorted({m for m in ID_RE.findall(scrubbed) if m.split("-")[0] in k.prefixes and m not in k.ids})
    if stray:
        why.append(f"it mentions record(s) that do not exist in this case: {', '.join(stray)}")
    unknown: list[str] = []
    for m in IP_RE.finditer(text):
        if m.group(0).lower() not in k.blob:
            unknown.append(m.group(0))
    for m in EMAIL_RE.finditer(text):
        if m.group(0).lower() not in k.blob:
            unknown.append(m.group(0))
    for m in DOMAIN_RE.finditer(text):
        tld = m.group(1).lower()
        if tld in KNOWN_TLDS and m.group(0).lower() not in k.blob and not any(m.group(0) in u for u in unknown):
            unknown.append(m.group(0))
    if unknown:
        why.append(f"it names {', '.join(sorted(set(unknown)))}, which is not in the recorded evidence")
    if overclaims(text):
        why.append("it states something as confirmed or certain; the rules never confirm, they only rate support")
    return why


def check_claim(k: Known, claim: dict) -> list[str]:
    text = str(claim.get("text", ""))
    cites = [str(c) for c in (claim.get("cites") or [])]
    why = check_text(k, text)
    if not cites:
        why.append("it cites no record")
    missing = sorted({c for c in cites if c not in k.ids})
    if missing:
        why.append(f"it cites record(s) that do not exist: {', '.join(missing)}")
    why += check_support(k, text, cites)
    hid, label = claim.get("hypothesis_id"), claim.get("label")
    if hid and hid not in cites and hid in k.hyp_labels:
        why.append(f"it gives a label for {hid} but does not cite {hid}")
    if hid or label:
        if hid not in k.hyp_labels:
            why.append(f"hypothesis {hid} does not exist in the latest reasoning run")
        elif label != k.hyp_labels[hid]:
            why.append(f"it says {hid} is '{label}' but the stored rule-based label is '{k.hyp_labels[hid]}'")
    return why


def _names(target: str) -> set[str]:
    """The target and the domain it belongs to: a finding about acme.test supports blocking bob@acme.test or a link on
    acme.test."""
    from urllib.parse import urlsplit
    t = str(target).strip().lower()
    out = {t}
    if "@" in t:
        out.add(t.rsplit("@", 1)[1])
    if t.startswith(("http://", "https://")):
        host = urlsplit(t).hostname
        if host:
            out.add(host)
    return {n for n in out if n}


def check_action(k: Known, template: str, target: str, rationale: str, cites: list[str], count_so_far: int) -> list[str]:
    why: list[str] = []
    if template not in TEMPLATES:
        return [f"'{template}' is not one of the fixed action templates"]
    if count_so_far >= MAX_ACTIONS:
        why.append(f"the limit of {MAX_ACTIONS} proposals per run is reached")
    kind = TEMPLATES[template]["target_kind"]
    if str(target).strip().lower() not in {t.lower() for t in k.targets.get(kind, set())}:
        why.append(f"the target '{target}' is not a recorded {TEMPLATES[template]['target_label'].lower()} in this case; "
                   "actions may only name something found in the evidence")
    cites = [str(c) for c in (cites or [])]
    if not cites:
        why.append("it cites no finding")
    else:
        missing = sorted({c for c in cites if c not in k.ids})
        if missing:
            why.append(f"it cites record(s) that do not exist: {', '.join(missing)}")
        elif template != "request_evidence" and not any(c in k.finding_ids for c in cites):
            why.append("an action must cite at least one recorded finding that justifies it")
        elif template != "request_evidence":
            about = [c for c in cites if c in k.finding_ids and any(n in k.texts.get(c, "") for n in _names(target))]
            if not about:
                why.append(f"none of the cited findings ({', '.join(c for c in cites if c in k.finding_ids)}) concerns "
                           f"'{target}'; cite the finding that names the target")
    why += [f"rationale: {w}" for w in check_text(k, rationale)]
    if (template, str(target).lower()) in k.proposed:
        why.append("the same action on the same target is already proposed")
    return why
