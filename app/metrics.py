from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

# ── Counters ────────────────────────────────────────────────────────────────

scans_total = Counter(
    "injection_scans_total",
    "Total number of tool results scanned",
    ["verdict"],  # labels: clean, blocked, flagged
)

detections_by_method = Counter(
    "injection_detections_by_method_total",
    "Detections broken down by detection layer",
    ["method"],  # labels: regex, llm_judge
)

# ── Histograms ──────────────────────────────────────────────────────────────

scan_latency = Histogram(
    "injection_scan_latency_ms",
    "End-to-end scan latency in milliseconds",
    buckets=[5, 10, 25, 50, 100, 250, 500, 1000],
)

# ── Gauges ──────────────────────────────────────────────────────────────────

threats_in_db = Gauge(
    "injection_threats_in_db_total",
    "Total threat documents stored in MongoDB",
)


def record_scan(verdict: str, method: str, latency_ms: float):
    scans_total.labels(verdict=verdict).inc()
    scan_latency.observe(latency_ms)
    if verdict in ("blocked", "flagged"):
        detections_by_method.labels(method=method).inc()


def get_metrics_output() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST
