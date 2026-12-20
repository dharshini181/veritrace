"""Text embedders for the knowledge base.

`local` (default): a deterministic hashed bag-of-words embedder. No model download, no network, same vector for the
same text on every machine, so tests and offline demos behave the same. Words are lower-cased, stop words dropped, a
light suffix stemmer applied, and unigrams plus bigrams are hashed into a fixed-size signed vector with sublinear term
weights, then L2-normalised. Good enough for a few hundred procedure sections; it matches words, not meanings.

`gemini` (optional): Google's embedding API. Used only when VERITRACE_AI=on, VERITRACE_EMBED=gemini and a Gemini key
are all set. Query text (which can include a customer's request) is then sent to Google. Any failure falls back to the
local embedder for that call and the caller is told.
"""
import hashlib
import json
import math
import os
import re
import urllib.error
import urllib.request

DIM = 4096
TOKEN_RE = re.compile(r"[a-z0-9]+")
STOP = set("""a an and are as at be been but by can do does for from has have if in into is it its may must no not of on
or so such than that the their then there these they this to was were when where which while who will with without
would you your we our any all each every other only also more most very just per via""".split())
SUFFIXES = ("ations", "ation", "ments", "ment", "ings", "ing", "ers", "ies", "ied", "ed", "es", "er", "ly", "s")
# Phrases written several ways: "logged in", "log-in", "sign in", "signed on" all become "signin".
PHRASES = [(re.compile(r"\b(?:sign|log)(?:ging|ging|ing|ged|ed|s)?[\s-]?(?:in|on)s?\b"), " signin "),
           (re.compile(r"\be-?mails?\b"), " email "), (re.compile(r"\bmulti[\s-]?factor\b"), " mfa ")]
# A few domain spellings that mean the same thing, so "timed out" finds "timeout" and "log in" finds "sign-in".
SYNONYMS = {"timed": "timeout", "timeouts": "timeout", "login": "signin", "logon": "signin", "logins": "signin",
            "phish": "phishing", "phishy": "phishing", "mfa": "mfa", "2fa": "mfa", "otp": "mfa", "powershell": "script",
            "macro": "script", "vbs": "script", "ps1": "script", "url": "link", "urls": "link", "links": "link",
            "fails": "fail", "failed": "fail", "failure": "fail", "failures": "fail", "error": "fail", "crash": "fail",
            "crashed": "fail", "eml": "email", "mail": "email", "e": "", "attachment": "attachment"}


def _stem(w: str) -> str:
    for suf in SUFFIXES:
        if w.endswith(suf) and len(w) - len(suf) >= 3:
            return w[: -len(suf)]
    return w


def tokens(text: str) -> list[str]:
    text = text.lower()
    for rx, rep in PHRASES:
        text = rx.sub(rep, text)
    out = []
    for w in TOKEN_RE.findall(text):
        w = SYNONYMS.get(w, w)
        if len(w) < 2 or w in STOP:
            continue
        out.append(_stem(w))
    return out


def _slot(feature: str) -> tuple[int, float]:
    h = int.from_bytes(hashlib.blake2b(feature.encode(), digest_size=8).digest(), "big")
    return h % DIM, (1.0 if (h >> 63) & 1 else -1.0)


def features(text: str) -> dict[str, float]:
    toks = tokens(text)
    counts: dict[str, float] = {}
    for t in toks:
        counts[t] = counts.get(t, 0) + 1.0
    for a, b in zip(toks, toks[1:]):
        k = f"{a}_{b}"
        counts[k] = counts.get(k, 0) + 0.5
    return counts


class Idf:
    """Inverse document frequency from the built-in corpus, so words every section shares (for example a document's
    title words) count less than words that tell sections apart. Its signature names the index, so a change to the
    corpus rebuilds the index instead of mixing two weightings."""

    def __init__(self, texts: list[str]):
        self.n = len(texts)
        self.df: dict[str, int] = {}
        for t in texts:
            for f in features(t):
                self.df[f] = self.df.get(f, 0) + 1
        self.signature = hashlib.sha256("\n".join(sorted(texts)).encode()).hexdigest()[:8]

    def weight(self, feat: str) -> float:
        return math.log((self.n + 1) / (self.df.get(feat, 0) + 1)) + 1.0


def local_embed(text: str, idf: "Idf | None" = None) -> list[float]:
    vec = [0.0] * DIM
    for feat, c in features(text).items():
        i, sign = _slot(feat)
        w = (1.0 + math.log(c)) if c >= 1 else c
        vec[i] += sign * w * (idf.weight(feat) if idf else 1.0)
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


# ------------------------------------------------------------------ optional remote embedder
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:batchEmbedContents"


def _gemini_key() -> str:
    return (os.environ.get("GEMINI_API_KEY") or
            (os.environ.get("VERITRACE_LLM_API_KEY", "") if os.environ.get("VERITRACE_LLM_PROVIDER", "").lower() == "gemini" else "")).strip()


def configured() -> str:
    """Which embedder the settings ask for: 'gemini' or 'local'."""
    want = os.environ.get("VERITRACE_EMBED", "local").strip().lower()
    if want == "gemini" and os.environ.get("VERITRACE_AI", "").lower() == "on" and _gemini_key():
        return "gemini"
    return "local"


def gemini_model() -> str:
    return os.environ.get("VERITRACE_EMBED_MODEL", "gemini-embedding-001").strip()


def gemini_embed(texts: list[str], task: str) -> list[list[float]]:
    model = gemini_model()
    body = {"requests": [{"model": f"models/{model}", "content": {"parts": [{"text": t[:8000]}]},
                          "taskType": task, "outputDimensionality": 768} for t in texts]}
    req = urllib.request.Request(GEMINI_URL.format(model=model), data=json.dumps(body).encode(), method="POST",
                                 headers={"content-type": "application/json", "x-goog-api-key": _gemini_key()})
    with urllib.request.urlopen(req, timeout=30) as r:  # nosec B310 - fixed https URL
        data = json.loads(r.read())
    out = []
    for e in data.get("embeddings", []):
        v = [float(x) for x in e.get("values", [])]
        n = math.sqrt(sum(x * x for x in v)) or 1.0
        out.append([x / n for x in v])
    if len(out) != len(texts):
        raise ValueError("the embedding service returned the wrong number of vectors")
    return out


class Embedder:
    """Embeds documents and queries with one named method. `name` goes into the collection name, so vectors from two
    embedders are never mixed in one index."""

    def __init__(self, name: str | None = None, idf: Idf | None = None):
        self.name = name or configured()
        self.idf = idf if self.name == "local" else None
        self.signature = f"{self.name}_{idf.signature}" if self.idf else self.name

    def documents(self, texts: list[str]) -> list[list[float]]:
        if self.name == "gemini":
            out: list[list[float]] = []
            for i in range(0, len(texts), 90):
                out += gemini_embed(texts[i:i + 90], "RETRIEVAL_DOCUMENT")
            return out
        return [local_embed(t, self.idf) for t in texts]

    def query(self, text: str) -> list[float]:
        if self.name == "gemini":
            try:
                return gemini_embed([text], "RETRIEVAL_QUERY")[0]
            except (urllib.error.URLError, TimeoutError, ValueError, OSError) as e:
                raise RuntimeError(f"the embedding service failed ({type(e).__name__})") from None
        return local_embed(text, self.idf)
