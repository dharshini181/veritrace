"""Stolen-data register endpoints.

Request bodies are parsed by hand rather than by a Pydantic model: FastAPI's validation errors echo the rejected
input, and here the input can be a stolen password or card number. Every error below names the problem, never the value.
"""
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile

from . import config, exposure
from .db import session

router = APIRouter(prefix="/api")


async def _json(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        raise HTTPException(status_code=422, detail="Send a JSON object.") from None
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="Send a JSON object.")
    return body


def _run(fn, *a, **k):
    with session() as conn:
        try:
            return fn(conn, *a, **k)
        except exposure.ExposureError as e:
            raise HTTPException(status_code=e.status, detail=str(e)) from None


@router.get("/incidents/{incident_id}/exposures")
def list_exposures(incident_id: str):
    return _run(exposure.list_for, incident_id)


@router.post("/incidents/{incident_id}/exposures")
async def add_exposures(incident_id: str, request: Request):
    """Body: {"data_type": "email", "values": ["..."] or "value": "...", "people_affected": 1, "evidence_id": null}."""
    b = await _json(request)
    values = b.get("values")
    if values is None and "value" in b:
        values = [b.get("value")]
    if not isinstance(values, list):
        raise HTTPException(status_code=422, detail="Give 'value' or a list of 'values'.")
    return _run(exposure.record, incident_id, str(b.get("data_type", "")), values, str(b.get("actor") or "analyst")[:80],
                b.get("people_affected", 1), b.get("evidence_id") or None)


@router.post("/incidents/{incident_id}/exposures/file")
async def add_exposure_file(incident_id: str, file: UploadFile = File(...), people_affected: int = Form(1),
                            evidence_id: str = Form(""), actor: str = Form("analyst")):
    data = await file.read(exposure.MAX_FILE + 1)
    if len(data) > exposure.MAX_FILE:
        raise HTTPException(status_code=413, detail="The file is larger than 20 MB.")
    return _run(exposure.record_file, incident_id, file.filename or "file", data, actor[:80], people_affected, evidence_id or None)


@router.post("/incidents/{incident_id}/exposures/from-evidence/{evidence_id}")
async def add_exposure_from_evidence(incident_id: str, evidence_id: str, request: Request):
    b = await _json(request)
    return _run(exposure.record_from_evidence, incident_id, evidence_id, str(b.get("actor") or "analyst")[:80], b.get("people_affected", 1))


@router.delete("/exposures/{exposure_id}")
async def delete_exposure(exposure_id: str, request: Request):
    b = await _json(request)
    return _run(exposure.remove, exposure_id, str(b.get("actor") or "analyst")[:80], str(b.get("reason") or ""))


@router.post("/exposures/check")
async def check_exposure(request: Request):
    """Body: {"value": "...", "data_type": "auto"}. Answers whether the value is in any incident's register."""
    b = await _json(request)
    return _run(exposure.check, b.get("value", ""), b.get("data_type") or None)


@router.post("/exposures/check-file")
async def check_exposure_file(file: UploadFile = File(...)):
    data = await file.read(exposure.MAX_FILE + 1)
    if len(data) > exposure.MAX_FILE:
        raise HTTPException(status_code=413, detail="The file is larger than 20 MB.")
    return _run(exposure.check_file, data)


@router.get("/exposures/info")
def exposure_info():
    return {"types": [{"id": k, "label": v} for k, v in exposure.TYPES.items()], "key_source": exposure.key_source(),
            "text_method": "HMAC-SHA256 with a secret key per organisation", "file_method": "SHA-256 of the file bytes",
            "max_bulk": exposure.MAX_BULK, "data_dir_has_key": (config.data_dir() / "exposure.key").exists()}
