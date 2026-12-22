import logging
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from openai import OpenAIError

from ops_triage.alerts.adapters import normalize_alert_payload
from ops_triage.alerts.graph import build_alert_graph
from ops_triage.alerts.store import qdrant_is_ready
from ops_triage.config import Settings, configure_logging, get_settings
from ops_triage.schemas import (
    AlertSource,
    AlertTriageResponse,
    DeltaCounts,
    TenableTriageRequest,
    TenableTriageResponse,
)
from ops_triage.vulnerabilities.delta import compute_delta
from ops_triage.vulnerabilities.graph import build_vulnerability_graph

logger = logging.getLogger(__name__)


def create_app(
    settings: Settings | None = None,
    alert_graph: Any | None = None,
    vuln_graph: Any | None = None,
    readiness_check: Callable[[Settings], bool] | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    check_qdrant = readiness_check or (lambda s: qdrant_is_ready(s))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        configure_logging(cfg.log_level)
        yield

    app = FastAPI(title="langgraph-ops-triage", version="0.1.0", lifespan=lifespan)
    app.state.settings = cfg
    app.state.alert_graph = alert_graph if alert_graph is not None else build_alert_graph()
    app.state.vuln_graph = vuln_graph if vuln_graph is not None else build_vulnerability_graph()

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/ready")
    def ready() -> JSONResponse:
        try:
            check_qdrant(cfg)
        except Exception:
            logger.warning("Qdrant readiness check failed", exc_info=True)
            return JSONResponse(
                status_code=503, content={"status": "not_ready", "qdrant": "error"}
            )
        return JSONResponse(status_code=200, content={"status": "ready", "qdrant": "ok"})

    # Sync handler runs in FastAPI's threadpool so blocking LLM/Qdrant calls do not stall the loop.
    @app.post("/api/v1/alerts/{source}", response_model=AlertTriageResponse)
    def ingest_alert(source: AlertSource, payload: dict[str, Any]) -> AlertTriageResponse:
        try:
            alert = normalize_alert_payload(source, payload)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        try:
            result = app.state.alert_graph.invoke({"alert": alert})
        except (OpenAIError, httpx.HTTPError, TimeoutError) as exc:
            logger.error("Alert triage upstream call failed (alert_id=%s)", alert.alert_id)
            raise HTTPException(
                status_code=503, detail="Upstream LLM or Qdrant request failed."
            ) from exc

        classification = result.get("classification")
        remediation = result.get("final_remediation")
        response = AlertTriageResponse(
            alert_id=alert.alert_id,
            source=alert.source,
            service=alert.service,
            environment=alert.environment,
            outcome=result["outcome"],
            classification=classification,
            remediation=remediation,
        )
        logger.info(
            "Alert triage completed (alert_id=%s, source=%s, outcome=%s)",
            response.alert_id,
            response.source,
            response.outcome,
        )
        return response

    @app.post("/api/v1/scans/tenable/triage", response_model=TenableTriageResponse)
    def triage_tenable_scan(body: TenableTriageRequest) -> TenableTriageResponse:
        new_findings, _, _ = compute_delta(
            body.previous_scan.findings, body.current_scan.findings
        )
        if len(new_findings) > cfg.max_new_findings:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Scan diff has {len(new_findings)} new findings, exceeding "
                    f"MAX_NEW_FINDINGS ({cfg.max_new_findings})."
                ),
            )

        result = app.state.vuln_graph.invoke(
            {
                "previous_findings": body.previous_scan.findings,
                "current_findings": body.current_scan.findings,
            },
            config={"max_concurrency": cfg.max_cve_concurrency},
        )
        enriched = result.get("enriched_cves", [])
        failed_count = sum(1 for item in enriched if item.status == "error")
        return TenableTriageResponse(
            previous_scan_id=body.previous_scan.scan_id,
            current_scan_id=body.current_scan.scan_id,
            counts=DeltaCounts(
                new=len(result.get("new_findings", [])),
                persistent=len(result.get("persistent_findings", [])),
                resolved=len(result.get("resolved_findings", [])),
                failed=failed_count,
            ),
            enriched_cves=enriched,
            jira_tickets=result.get("jira_tickets", []),
        )

    return app


app = create_app()
