import time
from app.models import ScanRequest, ScanResponse, ScanVerdict, DetectionMethod
from app.scanner.layer1_regex import scan_regex
from app.scanner.layer2_judge import scan_with_judge
from app.scanner.layer3_tagger import tag_content, build_flagged_note, BLOCKED_RESPONSE
from app.config import settings


async def run_pipeline(request: ScanRequest) -> tuple[ScanResponse, dict]:
    """
    Execute the 3-layer scanner pipeline.

    Returns:
        ScanResponse — the verdict and sanitized content for the caller
        dict — raw threat data for MongoDB (populated only if logging needed)
    """
    start = time.perf_counter()
    judge_reason: str | None = None

    # ── Layer 1: Regex (fast, ~1-3ms) ──────────────────────────────────────
    regex_result = scan_regex(request.content)

    if regex_result.confidence >= settings.regex_confidence_threshold:
        # High-confidence regex hit — block immediately, skip judge
        elapsed_ms = (time.perf_counter() - start) * 1000
        threat_data = _build_threat_data(request, "blocked", regex_result.confidence,
                                         "regex", regex_result.matched_patterns, None)
        return ScanResponse(
            verdict=ScanVerdict.blocked,
            confidence=regex_result.confidence,
            detection_method=DetectionMethod.regex,
            sanitized_content=BLOCKED_RESPONSE,
            matched_patterns=regex_result.matched_patterns,
            scan_ms=round(elapsed_ms, 2),
        ), threat_data

    # ── Layer 2: LLM Judge via Groq (50-120ms) ─────────────────────────────
    # Only runs if regex was inconclusive (confidence < threshold)
    # This covers sophisticated attacks that evade regex
    judge_result = await scan_with_judge(request.content)
    judge_reason = judge_result.reason

    # Combine signals: if both regex and judge agree, boost confidence
    combined_confidence = judge_result.confidence
    if regex_result.matched_patterns and judge_result.is_injection:
        combined_confidence = min(combined_confidence + 0.10, 1.0)

    elapsed_ms = (time.perf_counter() - start) * 1000

    if judge_result.is_injection and combined_confidence >= settings.judge_confidence_threshold:
        threat_data = _build_threat_data(request, "blocked", combined_confidence,
                                         "llm_judge", regex_result.matched_patterns, judge_reason)
        return ScanResponse(
            verdict=ScanVerdict.blocked,
            confidence=combined_confidence,
            detection_method=DetectionMethod.llm_judge,
            sanitized_content=BLOCKED_RESPONSE,
            matched_patterns=regex_result.matched_patterns,
            scan_ms=round(elapsed_ms, 2),
        ), threat_data

    if judge_result.is_injection and combined_confidence >= 0.50:
        # Suspicious but below block threshold — flag and pass with warning
        flagged_content = build_flagged_note(request.content, request.source, judge_reason or "")
        threat_data = _build_threat_data(request, "flagged", combined_confidence,
                                         "llm_judge", regex_result.matched_patterns, judge_reason)
        return ScanResponse(
            verdict=ScanVerdict.flagged,
            confidence=combined_confidence,
            detection_method=DetectionMethod.llm_judge,
            sanitized_content=flagged_content,
            matched_patterns=regex_result.matched_patterns,
            scan_ms=round(elapsed_ms, 2),
        ), threat_data

    # ── Layer 3: Clean — wrap in trust tags and return ─────────────────────
    safe_content = tag_content(request.content, request.source, trusted=False)
    return ScanResponse(
        verdict=ScanVerdict.clean,
        confidence=combined_confidence,
        detection_method=DetectionMethod.none,
        sanitized_content=safe_content,
        matched_patterns=[],
        scan_ms=round(elapsed_ms, 2),
    ), {}


def _build_threat_data(
    request: ScanRequest,
    verdict: str,
    confidence: float,
    method: str,
    patterns: list[str],
    judge_reason: str | None,
) -> dict:
    return {
        "agent_id": request.agent_id,
        "source": request.source.value,
        "tool_name": request.tool_name,
        "raw_content": request.content[:2000],  # truncate for storage
        "verdict": verdict,
        "confidence": confidence,
        "detection_method": method,
        "matched_patterns": patterns,
        "judge_reason": judge_reason,
    }
