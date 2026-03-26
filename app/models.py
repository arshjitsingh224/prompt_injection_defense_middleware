from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field
from datetime import datetime


class ToolSource(str, Enum):
    web = "web"
    email = "email"
    file = "file"
    api = "api"
    unknown = "unknown"


class ScanRequest(BaseModel):
    content: str = Field(..., description="Raw tool result content to scan")
    source: ToolSource = ToolSource.unknown
    tool_name: Optional[str] = None
    agent_id: Optional[str] = None


class DetectionMethod(str, Enum):
    regex = "regex"
    llm_judge = "llm_judge"
    none = "none"


class ScanVerdict(str, Enum):
    clean = "clean"
    blocked = "blocked"
    flagged = "flagged"  # suspicious but below block threshold — tagged + passed


class ScanResponse(BaseModel):
    verdict: ScanVerdict
    confidence: float
    detection_method: DetectionMethod
    sanitized_content: Optional[str] = None  # None if blocked
    matched_patterns: list[str] = []
    scan_ms: float
    threat_id: Optional[str] = None  # MongoDB _id if logged


class ThreatDocument(BaseModel):
    """Shape of a document stored in MongoDB threats collection."""
    agent_id: Optional[str]
    source: str
    tool_name: Optional[str]
    raw_content: str
    verdict: str
    confidence: float
    detection_method: str
    matched_patterns: list[str]
    judge_reason: Optional[str]
    timestamp: datetime = Field(default_factory=datetime.utcnow)
