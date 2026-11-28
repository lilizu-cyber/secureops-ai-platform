"""SecureOps AI backend entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.db.neo4j_client import close_driver
from app.routers import agents, alerts, broker, certification, graph, gpo, health, ingest, reports, timeline


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    close_driver()


app = FastAPI(
    title="SecureOps AI",
    description=(
        "Read-first MVP — AD authorization visibility: identity graph, risk scoring, "
        "attack paths, and AI alert triage. Write/action features are gated behind "
        "FEATURES_* flags (Wave 4)."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(ingest.router)
app.include_router(alerts.router)
app.include_router(graph.router)
app.include_router(gpo.router)
app.include_router(timeline.router)
app.include_router(reports.router)
app.include_router(agents.router)

if settings.features_broker_enabled:
    app.include_router(broker.router)

if settings.features_certification_enabled:
    app.include_router(certification.router)


@app.get("/", tags=["system"])
def root() -> dict:
    return {
        "name": "SecureOps AI",
        "mvp_mode": settings.mvp_mode,
        "docs": "/docs",
        "health": "/health",
        "features": settings.features_public,
    }
