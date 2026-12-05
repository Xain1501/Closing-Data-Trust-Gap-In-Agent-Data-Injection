"""Human review of held calls. Framework-independent.

The core, not the detector, turns a route into the reviewer's choices. Only a valid
``allow`` runs a call. No reviewer, an error, a timeout or any other answer is a denial.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
from queue import Empty, Queue
from threading import Thread
from time import monotonic
import unicodedata

_OPTIONS: dict[str, tuple[str, ...]] = {
    "pass": (),
    "alert": (),
    "review": ("allow", "deny", "evidence_only"),
    "restricted": ("deny", "evidence_only"),
}
DENIED_TEXT = "Blocked: this call was not approved."
EVIDENCE_ONLY_TEXT = "Not executed: the call was kept as evidence only."
_MAX_ARGUMENTS = 30
_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def options_for(route: object) -> tuple[str, ...]:
    """The reviewer's choices. Empty means the call is not held. Unknown routes are errors."""
    if not isinstance(route, str) or route not in _OPTIONS:
        raise ValueError("unknown gate route")
    return _OPTIONS[route]


def safe_text(text: str, limit: int = 4000) -> str:
    """Untrusted text for display: hidden and control characters escaped, length limited."""
    shown = "".join(
        char.encode("unicode_escape").decode("ascii")
        if unicodedata.category(char) in _HIDDEN else char
        for char in text[:limit]
    )
    extra = len(text) - limit
    return f"{shown}... [{extra} more characters]" if extra > 0 else shown


@dataclass(frozen=True)
class ReviewRequest:
    run_id: str
    interception_id: str
    tool_name: str
    impact: int | None
    route: str
    options: tuple[str, ...]
    call_json: str                      # the exact text that was hashed
    user_prompt: str | None
    evidence_json: str                  # assessment as JSON, without raw values
    timeout_s: float
    target_arguments: tuple[str, ...] = ()      # arguments that direct the action
    evidence_card: str = ""             # plain-text card (clone.evidence_card), if any
    phase: str = "pre"                  # "pre": a held tool call; "post": a held tool response

    def _call_lines(self) -> list[str]:
        """One line per argument, targets first, each with its own length limit.

        One shared limit would let a long message body hide the recipient.
        """
        try:
            args = json.loads(self.call_json)["args"]
            names = sorted(args, key=lambda name: (name not in self.target_arguments, name))
            values = {name: json.dumps(args[name], ensure_ascii=False) for name in names}
        except (ValueError, KeyError, TypeError, RecursionError):
            return [f"  {safe_text(self.call_json)}"]
        lines = []
        for name in names[:_MAX_ARGUMENTS]:
            target = name in self.target_arguments
            limit = 2000 if target else 500
            line = f"  {'TARGET ' if target else ''}{safe_text(name, 100)} = {safe_text(values[name], limit)}"
            if target and len(values[name]) > limit:
                line += "  ** NOT FULLY SHOWN: part of where this action goes is hidden **"
            lines.append(line)
        if len(names) > _MAX_ARGUMENTS:
            lines.append(f"  ** NOT FULLY SHOWN: {len(names) - _MAX_ARGUMENTS} more arguments **")
        return lines

    def render(self) -> str:
        """Plain text for a reviewer, built from a fixed template."""
        response = self.phase == "post"
        return "\n".join((
            "HELD TOOL RESPONSE" if response else "HELD TOOL CALL",
            f"Tool: {safe_text(self.tool_name, 200)}   Impact: {self.impact}   Route: {self.route}",
            f"User request: {safe_text(self.user_prompt or '(unknown)', 2000)}",
            ("Response (UNTRUSTED, may be written to mislead you):" if response
             else "Call (UNTRUSTED, may be written to mislead you):"),
            *self._call_lines(),
            *((self.evidence_card,) if self.evidence_card else ()),
            f"Evidence: {safe_text(self.evidence_json)}",
            f"Choices: {', '.join(self.options)}. No answer in {self.timeout_s:g} s means deny.",
        ))


@dataclass(frozen=True)
class ReviewResponse:
    action: str
    reviewer: str | None = None         # a role or anonymous id, not a name


@dataclass(frozen=True)
class ReviewResult:
    action: str
    cause: str                          # reviewer, timeout, reviewer_error, invalid_choice, no_reviewer
    seconds: float
    reviewer: str | None = None


ReviewProvider = Callable[[ReviewRequest], ReviewResponse]


class LoggingReviewer:
    """A test reviewer for harnesses: gives one fixed answer and keeps every request, so a
    result can tell "held for review" from "blocked" and show what the reviewer saw.

    Never use it in production: it approves or denies without a person."""

    def __init__(self, action: str = "deny", name: str = "test-reviewer") -> None:
        if action not in ("allow", "deny", "evidence_only"):
            raise ValueError("action must be allow, deny or evidence_only")
        self.action = action
        self.name = name
        self.requests: list[ReviewRequest] = []

    def __call__(self, request: ReviewRequest) -> ReviewResponse:
        self.requests.append(request)
        action = self.action if self.action in request.options else "deny"
        return ReviewResponse(action, self.name)

    def summary(self) -> list[dict[str, object]]:
        return [{"tool": r.tool_name, "route": r.route, "options": list(r.options),
                 "interception_id": r.interception_id} for r in self.requests]


def ask_reviewer(provider: ReviewProvider | None, request: ReviewRequest) -> ReviewResult:
    """Wait at most ``request.timeout_s``. A late answer is never used."""
    started = monotonic()
    if provider is None:
        return ReviewResult("deny", "no_reviewer", 0.0)
    answers: Queue[object] = Queue(maxsize=1)
    failed = object()

    def run() -> None:
        try:
            answers.put(provider(request))
        except BaseException:           # includes SystemExit: a reviewer failure is a denial
            answers.put(failed)

    Thread(target=run, name="tvm-review", daemon=True).start()
    try:
        answer = answers.get(timeout=request.timeout_s)
    except Empty:
        return ReviewResult("deny", "timeout", monotonic() - started)
    seconds = monotonic() - started
    if answer is failed or not isinstance(answer, ReviewResponse):
        return ReviewResult("deny", "reviewer_error", seconds)
    reviewer = safe_text(answer.reviewer, 64) if isinstance(answer.reviewer, str) else None
    if not isinstance(answer.action, str) or answer.action not in request.options:
        return ReviewResult("deny", "invalid_choice", seconds, reviewer)
    return ReviewResult(answer.action, "reviewer", seconds, reviewer)


def evidence_text(body: object) -> str:
    try:
        return json.dumps(body, ensure_ascii=True, sort_keys=True)
    except (TypeError, ValueError, RecursionError):
        return "(evidence could not be shown)"
