"""Adaptive tarpit delay calculation (async-safe, zero blocking sleeps)."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class TarpitPolicy:
    """Parameters controlling progressive artificial latency."""

    base_delay: float = 0.25
    repeat_step: float = 0.75
    large_file_threshold: int = 100_000
    large_file_penalty: float = 2.0
    max_delay: float = 10.0
    max_tracked_commands: int = 256

    def __post_init__(self) -> None:
        if self.base_delay < 0 or self.max_delay < 0:
            raise ValueError("Tarpit delays must be non-negative")
        if self.max_delay < self.base_delay:
            raise ValueError("max_delay must be >= base_delay")
        if self.max_tracked_commands < 1:
            raise ValueError("max_tracked_commands must be >= 1")


@dataclass(slots=True)
class TarpitTracker:
    """Tracks per-session command repetition with bounded LRU memory."""

    policy: TarpitPolicy = field(default_factory=TarpitPolicy)
    _command_counts: OrderedDict[str, int] = field(default_factory=OrderedDict, init=False)
    total_delay_seconds: float = field(default=0.0, init=False)

    def next_delay(self, command: str, *, target_size: int = 0) -> float:
        """Compute the next artificial delay in seconds and update session stats."""
        normalized = " ".join(command.strip().split())
        count = self._command_counts.get(normalized, 0) + 1
        self._command_counts[normalized] = count
        self._command_counts.move_to_end(normalized)
        while len(self._command_counts) > self.policy.max_tracked_commands:
            self._command_counts.popitem(last=False)

        delay = self.policy.base_delay + max(0, count - 1) * self.policy.repeat_step
        if target_size >= self.policy.large_file_threshold:
            delay += self.policy.large_file_penalty

        clamped = min(delay, self.policy.max_delay)
        self.total_delay_seconds += clamped
        return clamped
