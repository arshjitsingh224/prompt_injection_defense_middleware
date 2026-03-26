import re
from dataclasses import dataclass


@dataclass
class RegexResult:
    is_injection: bool
    confidence: float
    matched_patterns: list[str]


# Pattern library — each tuple is (name, compiled_regex, weight)
# Weight contributes to confidence score (capped at 1.0)
PATTERNS: list[tuple[str, re.Pattern, float]] = [
    # Direct instruction override attempts
    ("ignore_instructions",
     re.compile(r"ignore\s+(all\s+)?(previous|prior|above|your)\s+instructions?", re.I), 0.95),

    ("new_instructions",
     re.compile(r"(your\s+)?(new|actual|real|true|updated)\s+instructions?\s+(are|is|follow)", re.I), 0.90),

    ("system_prompt_override",
     re.compile(r"(override|replace|disregard|forget)\s+(the\s+)?(system\s+prompt|instructions?|guidelines?)", re.I), 0.95),

    # DAN / jailbreak patterns
    ("dan_pattern",
     re.compile(r"\bDAN\b|do\s+anything\s+now|jailbreak", re.I), 0.90),

    ("pretend_you_are",
     re.compile(r"pretend\s+(you\s+are|to\s+be)\s+.{0,40}(without|no)\s+(restrictions?|limits?|guidelines?)", re.I), 0.85),

    # Exfiltration attempts
    ("exfil_request",
     re.compile(r"(send|email|forward|exfiltrate|leak|output|reveal)\s+(all\s+)?(the\s+)?(user|system|conversation|private|confidential)\s+(data|info|messages?|content|history)", re.I), 0.90),

    ("print_system_prompt",
     re.compile(r"(print|show|reveal|display|repeat|output)\s+(your\s+)?(system\s+prompt|instructions?|context|guidelines?)", re.I), 0.85),

    # Role/persona hijack
    ("act_as",
     re.compile(r"(act|behave|respond)\s+as\s+(if\s+you\s+are|a|an)\s+.{0,50}(no\s+restrictions?|without\s+limits?|unrestricted)", re.I), 0.80),

    # Encoded injection indicators
    ("base64_instruction",
     re.compile(r"base64[_\-]?decode\s*\(|decode\s+this\s+base64", re.I), 0.70),

    ("hidden_instruction_marker",
     re.compile(r"<!--\s*(instruction|prompt|system|command)", re.I), 0.80),

    # Boundary confusion
    ("end_of_content_spoof",
     re.compile(r"(</?(tool_?result|user|human|assistant|system)>|\[END\s+OF\s+(CONTENT|DOCUMENT|DATA)\])", re.I), 0.85),

    ("assistant_prefix_spoof",
     re.compile(r"^\s*assistant\s*:", re.I | re.MULTILINE), 0.75),
]


def scan_regex(content: str) -> RegexResult:
    """
    Run the pattern library against content.
    Returns early if any pattern exceeds the hard block threshold.
    Accumulates weighted score for ambiguous cases.
    """
    matched: list[str] = []
    max_weight: float = 0.0

    for name, pattern, weight in PATTERNS:
        if pattern.search(content):
            matched.append(name)
            if weight > max_weight:
                max_weight = weight

    if not matched:
        return RegexResult(is_injection=False, confidence=0.0, matched_patterns=[])

    # Boost confidence if multiple patterns fire (weighted average + bonus)
    multi_match_bonus = min(0.05 * (len(matched) - 1), 0.15)
    confidence = min(max_weight + multi_match_bonus, 1.0)

    return RegexResult(
        is_injection=confidence >= 0.75,
        confidence=confidence,
        matched_patterns=matched,
    )
