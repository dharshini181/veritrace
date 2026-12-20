"""Knowledge base (RAG) endpoints: status, search, browse, reindex, plan from an instruction, and a service's grounding."""
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from .db import session
from .knowledge import rag

router = APIRouter(prefix="/api")


class PlanIn(BaseModel):
    instruction: str = Field(min_length=10, max_length=2000)


@router.get("/knowledge/status")
def kb_status():
    with session() as conn:
        return rag.status(conn)


@router.get("/knowledge/search")
def kb_search(q: str = Query(min_length=2, max_length=1000), kind: str | None = None, service: str | None = None,
              k: int = Query(default=6, ge=1, le=20)):
    if service and service not in ("phishing", "signin", "file_triage"):
        raise HTTPException(status_code=422, detail="Unknown service.")
    with session() as conn:
        return {"query": q, "results": rag.search(conn, q, k=k, kinds=[kind] if kind else None, service=service)}


@router.get("/knowledge/docs")
def kb_docs():
    with session() as conn:
        return rag.list_docs(conn)


@router.get("/knowledge/docs/{doc_id}")
def kb_doc(doc_id: str):
    with session() as conn:
        d = rag.get_doc(conn, doc_id[:60])
        if not d:
            raise HTTPException(status_code=404, detail="No such document.")
        return d


@router.post("/knowledge/reindex")
def kb_reindex():
    with session() as conn:
        return rag.reindex(conn)


@router.post("/knowledge/plan")
def kb_plan(body: PlanIn):
    with session() as conn:
        try:
            return rag.plan_from_instruction(conn, body.instruction)
        except rag.KnowledgeError as e:
            raise HTTPException(status_code=422, detail=str(e))


@router.get("/services/{service_id}/grounding")
def service_grounding(service_id: str):
    """The plan grounding and every failure-handling suggestion recorded for one service."""
    import json
    with session() as conn:
        if not conn.execute("SELECT 1 FROM services WHERE id = ?", (service_id,)).fetchone():
            raise HTTPException(status_code=404, detail=f"Service {service_id} not found.")
        rows = conn.execute("SELECT seq, ts, event, task_id, detail FROM service_events WHERE service_id = ? AND event IN "
                            "('plan_grounded', 'plan_grounding_unavailable', 'failure_advice', 'failure_advice_unavailable') "
                            "ORDER BY seq", (service_id,)).fetchall()
        names = {t["id"]: t["name"] for t in conn.execute("SELECT id, name FROM service_tasks WHERE service_id = ?", (service_id,))}
        plan = next((json.loads(r["detail"]) | {"ts": r["ts"]} for r in reversed(rows) if r["event"] == "plan_grounded"), None)
        if plan:
            plan["tasks"] = [{"id": tid, "name": names.get(tid, ""), **v} for tid, v in sorted(plan.get("tasks", {}).items())]
        advice = [{"ts": r["ts"], "task_id": r["task_id"], "task_name": names.get(r["task_id"], ""), **json.loads(r["detail"])}
                  for r in rows if r["event"] == "failure_advice"]
        unavailable = [json.loads(r["detail"]).get("reason", "") for r in rows if r["event"].endswith("_unavailable")]
        return {"plan": plan, "failure_advice": advice, "unavailable": unavailable}
