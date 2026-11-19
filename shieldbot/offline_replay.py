"""Bounded, in-memory replay of recorded network fixtures."""
from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass
from enum import StrEnum
from typing import Iterable


class Route(StrEnum):
    CHECK_UPDATES = "CHECK_UPDATES"
    FETCH_CONFIGURATION = "FETCH_CONFIGURATION"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class RecordedFrame:
    delay_seconds: float
    route: Route
    response: bytes


async def replay(frames: Iterable[RecordedFrame], *, speed: float = 10.0) -> list[tuple[Route, bytes]]:
    """Compress fixture time. Each request consumes its recorded local response."""
    if not math.isfinite(speed) or not 1 <= speed <= 100:
        raise ValueError("invalid replay speed")
    replies = []
    duration = 0.0
    for frame in frames:
        duration += frame.delay_seconds
        if (len(replies) >= 64 or not math.isfinite(duration) or frame.delay_seconds < 0
                or duration > 30 or type(frame.route) is not Route
                or type(frame.response) is not bytes or len(frame.response) > 64 * 1024):
            raise ValueError("fixture exceeds replay limits")
        await asyncio.sleep(frame.delay_seconds / speed)
        replies.append((frame.route, frame.response))
    return replies


def replay_timeline(frames: Iterable[RecordedFrame]) -> tuple[tuple[float, Route, bytes], ...]:
    """Advance a logical clock over recorded fixture delays without waiting."""
    timeline = []
    elapsed = 0.0
    for frame in frames:
        elapsed += frame.delay_seconds
        if (len(timeline) >= 64 or not math.isfinite(elapsed) or frame.delay_seconds < 0
                or elapsed > 86400 or type(frame.route) is not Route
                or type(frame.response) is not bytes or len(frame.response) > 64 * 1024):
            raise ValueError("fixture exceeds logical replay limits")
        timeline.append((elapsed, frame.route, frame.response))
    return tuple(timeline)
