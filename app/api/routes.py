from fastapi import APIRouter, Query
from fastapi.responses import Response
from app.models import ScanRequest, ScanResponse, ScanVerdict
from app.scanner.pipeline import run_pipeline
from app.db.mongo import log_threat, get_recent_threats, get_stats
from app.metrics import record_scan, get_metrics_output, threats_in_db

router = APIRouter()


@router.post("/scan", response_model=ScanResponse)
async def scan_tool_result(request: ScanRequest) -> ScanResponse:
    """
    Main endpoint. Submit a raw tool result for injection scanning.
    Returns sanitized content safe to inject into the agent's context window.
    """
    response, threat_data = await run_pipeline(request)

    # Log to MongoDB if threat detected
    if threat_data:
        threat_id = await log_threat(threat_data)
        response.threat_id = threat_id

    # Record Prometheus metrics
    record_scan(
        verdict=response.verdict.value,
        method=response.detection_method.value,
        latency_ms=response.scan_ms,
    )

    return response


@router.get("/threats")
async def list_threats(
    limit: int = Query(default=20, le=100),
    verdict: str | None = Query(default=None, description="Filter by verdict: blocked, flagged"),
):
    """Recent threat log entries from MongoDB, newest first."""
    threats = await get_recent_threats(limit=limit, verdict_filter=verdict)
    return {"threats": threats, "count": len(threats)}


@router.get("/stats")
async def stats():
    """Aggregated threat counts from MongoDB."""
    data = await get_stats()
    threats_in_db.set(data["total_threats_logged"])
    return data


@router.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint."""
    output, content_type = get_metrics_output()
    return Response(content=output, media_type=content_type)


@router.get("/health")
async def health():
    return {"status": "ok"}
