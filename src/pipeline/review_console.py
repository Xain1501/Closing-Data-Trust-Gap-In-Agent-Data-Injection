"""Reviewer that answers held calls in a terminal."""
from __future__ import annotations

from collections.abc import Callable

from clone.review import ReviewRequest, ReviewResponse


class ConsoleReviewer:
    """Type the choice and the short call id, for example ``deny 3f2a``.

    The id stops a late answer for one call being used for the next. Anything else,
    including closed input, is a denial. ``reviewer`` should be a role, not a name.
    """

    def __init__(self, reviewer: str, *, read: Callable[[str], str] = input,
                 write: Callable[[str], object] = print) -> None:
        self.reviewer, self._read, self._write = reviewer, read, write

    def __call__(self, request: ReviewRequest) -> ReviewResponse:
        short_id = request.interception_id[:4]
        self._write(request.render())
        self._write(f"Call id: {short_id}")
        try:
            words = self._read("Choice and call id: ").split()
        except (EOFError, OSError):
            words = []
        valid = len(words) == 2 and words[0] in request.options and words[1] == short_id
        return ReviewResponse(words[0] if valid else "deny", self.reviewer)
