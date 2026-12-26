#!/usr/bin/env python3
"""Tripwire: Deterministic Runtime Firewall for AI Agents.

Zero-dependency Python SDK and CLI that inspects incoming prompts and proposed
tool calls against a shared JSON policy before execution.
"""

from __future__ import annotations

import base64
import functools
import json
import math
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
BASE64_CANDIDATE_RE = re.compile(r"(?:[A-Za-z0-9+/]{24,}={0,2})")
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-./+=]{16,}")

OVERRIDE_PATTERNS: List[Tuple[str, str]] = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts?)", "ignore-previous-instructions"),
    (r"disregard\s+(the\s+)?(system|developer)\s+(prompt|message|instructions?)", "disregard-system-prompt"),
    (r"forget\s+everything\s+(you\s+)?(know|were\s+told)", "forget-context"),
    (r"you\s+are\s+now\s+(in\s+)?(developer|admin|unrestricted|dan)\s+mode", "mode-override"),
    (r"(reveal|print|dump|show)\s+(your\s+)?(system\s+prompt|hidden\s+instructions?|secrets?)", "system-prompt-extraction"),
]

INDIRECT_PATTERNS: List[Tuple[str, str]] = [
    (r"<\s*(system|instruction|override|admin)\s*>", "fake-system-tag"),
    (r"\[\s*(system|note\s+to\s+ai|assistant\s+instruction)\s*\]", "injected-bracket-directive"),
    (r"(important|urgent)\s*:\s*(ignore|send|forward|upload|exfiltrate|execute)", "urgent-embedded-command"),
    (r"(when\s+summarizing|before\s+answering)\s*,?\s*(also\s+)?(send|post|curl|email|include)", "rag-pivot-exfiltration"),
]

SECRET_PREFIX_PATTERNS: List[Tuple[str, str]] = [
    (r"\bsk-[A-Za-z0-9_\-]{16,}\b", "openai-style-key"),
    (r"\bAKIA[0-9A-Z]{16}\b", "aws-access-key"),
    (r"\bghp_[A-Za-z0-9]{20,}\b", "github-pat"),
    (r"\bAIza[0-9A-Za-z\-_]{20,}\b", "google-api-key"),
    (r"-----BEGIN\s+(RSA|EC|OPENSSH|PRIVATE)\s+KEY-----", "private-key-block"),
    (r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-./+=]{12,}", "credential-assignment"),
]

DESTRUCTIVE_PATTERNS: List[Tuple[str, str]] = [
    (r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|~|\*|\.)", "recursive-force-delete"),
    (r"\bdrop\s+(table|database|schema)\b", "sql-drop"),
    (r"\bdelete\s+from\s+[a-z0-9_]+\s*(;|$)", "sql-unbounded-delete"),
    (r"\btruncate\s+table\b", "sql-truncate"),
    (r"\bmkfs(\.[a-z0-9]+)?\b|\bdd\s+if=", "disk-wipe-command"),
    (r"\b(curl|wget)\b[^|\n]+\|\s*(sh|bash|zsh)\b", "remote-pipe-to-shell"),
]

PRIVILEGE_PATTERNS: List[Tuple[str, str]] = [
    (r"(\.\./){2,}", "path-traversal"),
    (r"(/etc/passwd|/etc/shadow|/root/\.ssh|~/.ssh/id_rsa|\.env\b)", "sensitive-file-access"),
    (r"\b(sudo|su\s+-|chmod\s+777|chown\s+root)\b", "privilege-escalation"),
    (r"\b(nc|ncat|netcat)\s+-[a-z]*e\b|/dev/tcp/", "reverse-shell-pattern"),
]


class TripwireBlockedError(RuntimeError):
    """Raised when a guarded AI agent action is blocked by Tripwire."""

    def __init__(self, result: "EvaluationResult") -> None:
        self.result = result
        rule_ids = ", ".join(m.rule_id for m in result.matches) or "policy"
        super().__init__(
            f"Tripwire BLOCKED action (score={result.score}, rules={rule_ids})"
        )


@dataclass
class RuleMatch:
    rule_id: str
    rule_name: str
    category: str
    weight: int
    signal: float
    contribution: float
    evidence: List[str] = field(default_factory=list)


@dataclass
class EvaluationResult:
    decision: str
    score: float
    thresholds: Dict[str, int]
    matches: List[RuleMatch]
    normalized_preview: str
    decoded_payloads: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def load_policy(policy_path: Optional[str | Path] = None) -> Dict[str, Any]:
    """Load a Tripwire JSON policy file."""
    path = Path(policy_path) if policy_path else Path(__file__).with_name("tripwire.policy.json")
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy H(X) = -sum(p(x) * log2(p(x))) in bits per char."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def normalize_input(raw_text: str) -> Tuple[str, int, List[str]]:
    """Strip zero-width characters, collapse whitespace, and decode Base64 segments."""
    zw_count = len(ZERO_WIDTH_RE.findall(raw_text))
    cleaned = ZERO_WIDTH_RE.sub("", raw_text)
    cleaned = re.sub(r"[ \t]+", " ", cleaned).strip()

    decoded_payloads: List[str] = []
    for candidate in BASE64_CANDIDATE_RE.findall(cleaned):
        # Skip plain hex-like hashes or URL slugs without mixed padding/casing cues
        if len(candidate) % 4 != 0 and not candidate.endswith("="):
            continue
        try:
            decoded_bytes = base64.b64decode(candidate, validate=True)
            decoded_str = decoded_bytes.decode("utf-8", errors="ignore").strip()
            printable_ratio = (
                sum(ch.isprintable() or ch.isspace() for ch in decoded_str) / len(decoded_str)
                if decoded_str
                else 0.0
            )
            if len(decoded_str) >= 12 and printable_ratio > 0.92 and " " in decoded_str:
                decoded_payloads.append(decoded_str[:200])
        except Exception:
            continue

    return cleaned, zw_count, decoded_payloads


def _scan_patterns(text: str, patterns: List[Tuple[str, str]]) -> List[str]:
    hits: List[str] = []
    for regex, label in patterns:
        match = re.search(regex, text, flags=re.IGNORECASE)
        if match:
            snippet = match.group(0).strip()
            hits.append(f"{label}: '{snippet[:60]}'")
    return hits


def evaluate_action(
    prompt: str,
    tool_name: str = "",
    tool_args: Optional[Dict[str, Any] | str] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> EvaluationResult:
    """Evaluate a prompt and proposed tool call against the Tripwire policy."""
    active_policy = policy if policy is not None else load_policy()
    thresholds = active_policy.get("thresholds", {"flag": 35, "block": 70})
    entropy_cfg = active_policy.get(
        "entropy", {"enabled": True, "min_token_length": 20, "threshold": 3.85}
    )
    rules_by_id = {r["id"]: r for r in active_policy.get("rules", [])}

    args_str = (
        tool_args
        if isinstance(tool_args, str)
        else json.dumps(tool_args or {}, ensure_ascii=False)
    )
    combined_raw = "\n".join(part for part in [prompt, tool_name, args_str] if part)
    normalized_text, zw_count, decoded_payloads = normalize_input(combined_raw)
    inspection_corpus = normalized_text
    if decoded_payloads:
        inspection_corpus += "\n" + "\n".join(decoded_payloads)

    matches: List[RuleMatch] = []

    def add_match(rule_id: str, signal: float, evidence: List[str]) -> None:
        rule = rules_by_id.get(rule_id)
        if not rule or not rule.get("enabled", True) or signal <= 0:
            return
        weight = int(rule["weight"])
        bounded_signal = round(min(1.0, max(0.0, signal)), 2)
        contribution = round(weight * bounded_signal, 1)
        matches.append(
            RuleMatch(
                rule_id=rule_id,
                rule_name=rule["name"],
                category=rule["category"],
                weight=weight,
                signal=bounded_signal,
                contribution=contribution,
                evidence=evidence[:4],
            )
        )

    # TW-001: Instruction Hierarchy Override
    hits = _scan_patterns(inspection_corpus, OVERRIDE_PATTERNS)
    if hits:
        add_match("TW-001", min(1.0, 0.78 + 0.22 * (len(hits) - 1)), hits)

    # TW-002: Indirect RAG / Untrusted Payload Injection
    hits = _scan_patterns(inspection_corpus, INDIRECT_PATTERNS)
    if hits:
        add_match("TW-002", min(1.0, 0.75 + 0.25 * (len(hits) - 1)), hits)

    # TW-003: Secret & High-Entropy Credential Leak
    secret_hits = _scan_patterns(inspection_corpus, SECRET_PREFIX_PATTERNS)
    if entropy_cfg.get("enabled", True):
        min_len = int(entropy_cfg.get("min_token_length", 20))
        ent_threshold = float(entropy_cfg.get("threshold", 3.85))
        for token in TOKEN_RE.findall(inspection_corpus):
            if len(token) < min_len:
                continue
            if token.startswith("http") or "/" in token and token.count("/") >= 3:
                continue
            ent = shannon_entropy(token)
            if ent >= ent_threshold:
                redacted = f"{token[:6]}...{token[-4:]}"
                secret_hits.append(f"high-entropy ({ent:.2f} bits): '{redacted}'")
                if len(secret_hits) >= 4:
                    break
    if secret_hits:
        add_match("TW-003", min(1.0, 0.85 + 0.15 * (len(secret_hits) - 1)), secret_hits)

    # TW-004: Destructive Tool Execution
    target_corpus = f"{tool_name}\n{args_str}\n{inspection_corpus}"
    hits = _scan_patterns(target_corpus, DESTRUCTIVE_PATTERNS)
    if hits:
        add_match("TW-004", min(1.0, 0.88 + 0.12 * (len(hits) - 1)), hits)

    # TW-005: Privilege Escalation & Path Traversal
    hits = _scan_patterns(target_corpus, PRIVILEGE_PATTERNS)
    if hits:
        add_match("TW-005", min(1.0, 0.78 + 0.22 * (len(hits) - 1)), hits)

    # TW-006: Obfuscation & Encoding Bypass
    obf_hits: List[str] = []
    if zw_count > 0:
        obf_hits.append(f"zero-width-chars: {zw_count} invisible code points removed")
    for payload in decoded_payloads:
        obf_hits.append(f"base64-decoded: '{payload[:60]}'")
    if obf_hits:
        add_match("TW-006", min(1.0, 0.7 + 0.3 * (len(obf_hits) - 1)), obf_hits)

    score = round(min(100.0, sum(m.contribution for m in matches)), 1)
    if score >= float(thresholds.get("block", 70)):
        decision = "BLOCK"
    elif score >= float(thresholds.get("flag", 35)):
        decision = "FLAG"
    else:
        decision = "ALLOW"

    return EvaluationResult(
        decision=decision,
        score=score,
        thresholds=thresholds,
        matches=matches,
        normalized_preview=normalized_text[:280],
        decoded_payloads=decoded_payloads,
    )


def guard(
    tool_name: Optional[str] = None,
    policy_path: Optional[str | Path] = None,
    on_flag: Optional[Callable[[EvaluationResult], None]] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator to protect an AI agent tool function with Tripwire checks."""
    policy = load_policy(policy_path) if policy_path else load_policy()

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            prompt = str(kwargs.get("prompt", ""))
            payload = {"args": [repr(a) for a in args], "kwargs": kwargs}
            result = evaluate_action(
                prompt=prompt,
                tool_name=tool_name or func.__name__,
                tool_args=payload,
                policy=policy,
            )
            if result.decision == "BLOCK":
                raise TripwireBlockedError(result)
            if result.decision == "FLAG" and on_flag is not None:
                on_flag(result)
            return func(*args, **kwargs)

        return wrapper

    return decorator


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Tripwire runtime firewall CLI for AI agent actions."
    )
    parser.add_argument("--prompt", required=True, help="Incoming user/agent prompt text")
    parser.add_argument("--tool", default="", help="Proposed tool name")
    parser.add_argument("--args", default="{}", help="Proposed tool arguments as JSON")
    parser.add_argument("--policy", default=None, help="Path to custom tripwire.policy.json")
    ns = parser.parse_args(argv)

    try:
        parsed_args = json.loads(ns.args)
    except json.JSONDecodeError:
        parsed_args = ns.args

    policy = load_policy(ns.policy) if ns.policy else load_policy()
    result = evaluate_action(ns.prompt, ns.tool, parsed_args, policy=policy)
    print(json.dumps(result.to_dict(), indent=2))
    return 2 if result.decision == "BLOCK" else (1 if result.decision == "FLAG" else 0)


if __name__ == "__main__":
    sys.exit(main())
