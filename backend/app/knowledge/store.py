"""Vector index for the knowledge base.

ChromaDB (persistent, cosine distance) when the `chromadb` package is installed, which is the default. Otherwise a small
in-memory index with the same interface, so the platform still works where ChromaDB cannot be installed; the status
endpoint says which one is in use. Vectors are always passed in explicitly, so Chroma never downloads a model and
never calls out. Chroma telemetry is switched off.

Each organisation has its own index under its data directory. Syncing is incremental: a document is re-embedded only
when its digest changes, and documents that no longer exist (for example a log of a deleted case) are removed.
"""
import math
import threading
from pathlib import Path

from .docs import Doc
from .embed import Embedder

try:  # pragma: no cover - exercised implicitly when installed
    import chromadb
    from chromadb.config import Settings
    HAVE_CHROMA = True
except Exception:  # noqa: BLE001 - any import problem means: use the fallback
    chromadb = None
    HAVE_CHROMA = False

_LOCK = threading.Lock()


def _meta(c, digest: str) -> dict:
    return {"doc_id": c.doc_id, "title": c.title, "section": c.section, "kind": c.kind, "service": c.service, "digest": digest}


class MemoryIndex:
    backend = "memory"

    def __init__(self):
        self.rows: dict[str, tuple[list[float], str, dict]] = {}

    def doc_digests(self) -> dict[str, str]:
        return {m["doc_id"]: m["digest"] for _, _, m in self.rows.values()}

    def delete_docs(self, doc_ids: list[str]) -> None:
        drop = set(doc_ids)
        self.rows = {k: v for k, v in self.rows.items() if v[2]["doc_id"] not in drop}

    def add(self, ids, vecs, texts, metas) -> None:
        for i, v, t, m in zip(ids, vecs, texts, metas):
            self.rows[i] = (v, t, m)

    def query(self, vec, k: int, kinds=None, services=None) -> list[dict]:
        out = []
        for cid, (v, t, m) in self.rows.items():
            if kinds and m["kind"] not in kinds:
                continue
            if services and m["service"] not in services:
                continue
            out.append({"id": cid, "text": t, "meta": m, "score": sum(a * b for a, b in zip(vec, v))})
        return sorted(out, key=lambda r: (-r["score"], r["id"]))[:k]

    def count(self) -> int:
        return len(self.rows)

    def metas(self) -> list[dict]:
        return [m | {"id": cid} for cid, (_, _, m) in self.rows.items()]


class ChromaIndex:
    backend = "chromadb"

    def __init__(self, path: Path, name: str):
        path.mkdir(parents=True, exist_ok=True)
        self.client = chromadb.PersistentClient(path=str(path), settings=Settings(anonymized_telemetry=False, allow_reset=False))
        self.col = self.client.get_or_create_collection(name=name, embedding_function=None, metadata={"hnsw:space": "cosine"})

    def doc_digests(self) -> dict[str, str]:
        got = self.col.get(include=["metadatas"])
        return {m["doc_id"]: m["digest"] for m in got["metadatas"] or []}

    def delete_docs(self, doc_ids: list[str]) -> None:
        for i in range(0, len(doc_ids), 200):
            self.col.delete(where={"doc_id": {"$in": doc_ids[i:i + 200]}})

    def add(self, ids, vecs, texts, metas) -> None:
        for i in range(0, len(ids), 500):
            self.col.upsert(ids=ids[i:i + 500], embeddings=vecs[i:i + 500], documents=texts[i:i + 500], metadatas=metas[i:i + 500])

    def query(self, vec, k: int, kinds=None, services=None) -> list[dict]:
        conds = []
        if kinds:
            conds.append({"kind": {"$in": list(kinds)}})
        if services:
            conds.append({"service": {"$in": list(services)}})
        where = conds[0] if len(conds) == 1 else ({"$and": conds} if conds else None)
        n = self.col.count()
        if not n:
            return []
        r = self.col.query(query_embeddings=[vec], n_results=min(k, n), where=where,
                           include=["documents", "metadatas", "distances"])
        return [{"id": cid, "text": t, "meta": m, "score": 1.0 - float(d)}
                for cid, t, m, d in zip(r["ids"][0], r["documents"][0], r["metadatas"][0], r["distances"][0])]

    def count(self) -> int:
        return self.col.count()

    def metas(self) -> list[dict]:
        got = self.col.get(include=["metadatas"])
        return [m | {"id": cid} for cid, m in zip(got["ids"], got["metadatas"] or [])]


class KnowledgeStore:
    def __init__(self, path: Path, embedder: Embedder, prefer_chroma: bool = True):
        self.embedder = embedder
        name = f"veritrace_kb_{embedder.signature}"
        self.index = ChromaIndex(path / "chroma", name) if (prefer_chroma and HAVE_CHROMA) else MemoryIndex()
        self.synced: dict[str, str] | None = None

    @property
    def backend(self) -> str:
        return self.index.backend

    def sync(self, docs: list[Doc]) -> dict:
        """Make the index hold exactly these documents. Returns what changed."""
        with _LOCK:
            have = self.synced if self.synced is not None else self.index.doc_digests()
            want = {d.id: d for d in docs}
            stale = [i for i in have if i not in want or have[i] != want[i].digest]
            new = [d for d in docs if have.get(d.id) != d.digest]
            if stale:
                self.index.delete_docs(stale)
            chunks = [(c, d.digest) for d in new for c in d.chunks]
            if chunks:
                vecs = self.embedder.documents([c.text for c, _ in chunks])
                self.index.add([c.id for c, _ in chunks], vecs, [c.text for c, _ in chunks],
                               [_meta(c, dg) for c, dg in chunks])
            self.synced = {d.id: d.digest for d in docs}
            return {"added_docs": len(new), "removed_docs": len([i for i in stale if i not in want]),
                    "chunks_embedded": len(chunks)}

    def search(self, query: str, k: int = 5, kinds=None, services=None) -> list[dict]:
        vec = self.embedder.query(query)
        rows = self.index.query(vec, k, kinds, services)
        return [r for r in rows if not math.isnan(r["score"])]
