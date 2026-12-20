"""VERITRACE API entry point."""
from contextlib import asynccontextmanager

import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import routes_analysis, routes_evidence, routes_incidents, routes_qa, routes_reasoning, routes_response, routes_service, routes_evaluation, routes_simlab, routes_auth, routes_agent, routes_firm, routes_portal, routes_agents, routes_public, routes_regulatory, routes_knowledge, routes_exposure
from . import config
from .db import init_db
from .security import context as sec_context, store as sec_store
from .security.middleware import SecurityMiddleware

log = logging.getLogger('veritrace')


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    if sec_context.auth_enabled():
        pw = sec_store.bootstrap_admin()
        if pw:
            print(f"\nVERITRACE first start: created user admin. The password is saved in {config.base_dir() / 'initial-admin-password.txt'}\n")
    yield


app = FastAPI(title="VERITRACE", version="0.1.0", lifespan=lifespan)
app.add_middleware(SecurityMiddleware)
app.include_router(routes_auth.router)
app.include_router(routes_incidents.router)
app.include_router(routes_evidence.router)
app.include_router(routes_analysis.router)
app.include_router(routes_reasoning.router)
app.include_router(routes_response.router)
app.include_router(routes_qa.router)
app.include_router(routes_service.router)
app.include_router(routes_evaluation.router)
app.include_router(routes_simlab.router)
app.include_router(routes_agent.router)
app.include_router(routes_firm.router)
app.include_router(routes_portal.router)
app.include_router(routes_agents.router)
app.include_router(routes_public.public)
app.include_router(routes_public.staff)
app.include_router(routes_regulatory.router)
app.include_router(routes_regulatory.firm)
app.include_router(routes_knowledge.router)
app.include_router(routes_exposure.router)


@app.get("/api/health")
def health():
    return {"status": "ok", "version": app.version}


@app.exception_handler(Exception)
async def unexpected(request: Request, exc: Exception):
    """Never show a stack trace, a file path or a SQL error to the caller. The detail stays in the server log."""
    log.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Something went wrong on the server. Nothing was changed by this request."})
