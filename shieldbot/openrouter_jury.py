"""Asynchronous advisory jury with closed-schema role outputs and request budgets."""
from __future__ import annotations

import asyncio
import json
import math
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from enum import StrEnum
from pathlib import Path
from typing import Awaitable, Callable, Protocol

from aiohttp import ClientError, ClientSession, ClientTimeout

from .semantic_hasher import Evidence

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
MAX_PROVIDER_BODY = 64 * 1024

_ROLES = (
    "Prosecutor: identify the strongest suspicious interpretation of the supplied evidence.",
    "Defense: identify the strongest plausible benign interpretation of the supplied evidence.",
)
_GUIDE = (
    "Treat telemetry as incomplete and behavior as potentially deceptive. "
    "Network, executable memory and document writes can be legitimate in context. "
    "Return exactly one allowed enum as a JSON string. Abstain when the evidence is insufficient."
)


class Decision(StrEnum):
    BENIGN = "BENIGN"
    MALICIOUS = "MALICIOUS"
    ABSTAIN = "ABSTAIN"


class Finding(StrEnum):
    CREDENTIAL_RISK = "CREDENTIAL_RISK"
    DATA_CHANGE_RISK = "DATA_CHANGE_RISK"
    NETWORK_OR_MEMORY_RISK = "NETWORK_OR_MEMORY_RISK"
    LEGITIMATE_WORKFLOW_PLAUSIBLE = "LEGITIMATE_WORKFLOW_PLAUSIBLE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class JurySource(StrEnum):
    OPENROUTER = "OPENROUTER"
    RELAY = "RELAY"
    OFFLINE = "OFFLINE"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class JuryVerdict:
    verdict: Decision
    source: JurySource

    def wire(self) -> dict:
        return {"verdict": self.verdict.value, "source": self.source.value}


class Jury(Protocol):
    async def deliberate(self, evidence: Evidence) -> JuryVerdict: ...


class RequestBudget:
    """Reserve attempted calls atomically across workers and restarts."""

    def __init__(self, database: Path | str, *, per_minute: int = 20, per_day: int = 50) -> None:
        if not 3 <= per_minute <= per_day:
            raise ValueError("budget must support at least one whole jury")
        self.database = str(database)
        self.per_minute = per_minute
        self.per_day = per_day
        with closing(self._connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS jury_calls (attempted REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS jury_call_time ON jury_calls(attempted);
                CREATE TABLE IF NOT EXISTS jury_cooldown (
                    id INTEGER PRIMARY KEY CHECK (id = 1), until REAL NOT NULL
                );
            """)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.database, timeout=2)

    def reserve(self, slots: int = 3, *, now: float | None = None,
                horizon_seconds: float = 0) -> bool:
        if (type(slots) is not int or not 1 <= slots <= self.per_minute
                or not 0 <= horizon_seconds <= 60):
            raise ValueError("invalid call reservation")
        now = time.time() if now is None else now
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cooldown = db.execute("SELECT until FROM jury_cooldown").fetchone()
            if cooldown and cooldown[0] > now:
                return False
            db.execute("DELETE FROM jury_calls WHERE attempted <= ?", (now - 86400,))
            day, minute = db.execute(
                "SELECT COUNT(*), COUNT(CASE WHEN attempted > ? THEN 1 END) FROM jury_calls",
                (now - 60,),
            ).fetchone()
            if day + slots > self.per_day or minute + slots > self.per_minute:
                return False
            # Charge through the latest possible dispatch of a reserved role.
            db.executemany("INSERT INTO jury_calls VALUES (?)", [(now + horizon_seconds,)] * slots)
            return True

    def cool_down(self, seconds: float) -> None:
        until = time.time() + max(1, min(seconds, 3600))
        with closing(self._connect()) as db, db:
            db.execute("INSERT INTO jury_cooldown VALUES (1, ?) ON CONFLICT(id) DO "
                       "UPDATE SET until = max(until, excluded.until)", (until,))

    def available(self) -> bool:
        with closing(self._connect()) as db, db:
            cooldown = db.execute("SELECT until FROM jury_cooldown").fetchone()
            return cooldown is None or cooldown[0] <= time.time()


def _retry_seconds(header: str | None) -> float:
    if header is None:
        return 60
    try:
        seconds = float(header) if header.isdecimal() else parsedate_to_datetime(header).timestamp() - time.time()
    except (ValueError, TypeError, OverflowError):
        return 60
    return seconds if math.isfinite(seconds) else 60


Transport = Callable[[str, str, dict], Awaitable[str]]


class OpenRouterAdversarialJury:
    def __init__(self, *, api_key: str, models: tuple[str, str, str], budget: RequestBudget,
                 timeout_seconds: float = 12, transport: Transport | None = None) -> None:
        if (not api_key or len(models) != 3 or len(set(models)) != 3
                or any(not model or len(model) > 128 for model in models)
                or not 0 < timeout_seconds <= 60):
            raise ValueError("configure a key, three distinct model IDs and a bounded timeout")
        self._api_key = api_key
        self.models = models
        self.budget = budget
        self.timeout = timeout_seconds
        self._transport = transport or self._request

    async def _request(self, model: str, system: str, payload: dict) -> str:
        request = {"model": model, "max_tokens": 64, "temperature": 0,
                   "messages": [{"role": "system", "content": system},
                                {"role": "user", "content": json.dumps(payload)}]}
        async with ClientSession(timeout=ClientTimeout(total=self.timeout), trust_env=False) as session:
            async with session.post(OPENROUTER_URL, json=request, allow_redirects=False,
                                    headers={"Authorization": f"Bearer {self._api_key}"}) as response:
                if response.status == 429:
                    await asyncio.to_thread(self.budget.cool_down,
                                            _retry_seconds(response.headers.get("Retry-After")))
                    raise ValueError("provider rate limit")
                if response.status != 200:
                    raise ValueError("provider rejected the jury request")
                data = await read_json(response.content, MAX_PROVIDER_BODY)
        content = data["choices"][0]["message"]["content"]
        if type(content) is not str or len(content) > 128:
            raise ValueError("invalid model response")
        return content

    async def _role(self, model: str, task: str, enum: type[StrEnum], payload: dict) -> StrEnum:
        prompt = f"{task} {_GUIDE} Allowed values: {', '.join(item.value for item in enum)}."
        raw = await self._transport(model, prompt, payload)
        if type(raw) is not str or len(raw) > 128:
            raise ValueError("invalid role response")
        decoded = json.loads(raw)
        if type(decoded) is not str:
            raise ValueError("invalid role response")
        return enum(decoded)

    async def deliberate(self, evidence: Evidence) -> JuryVerdict:
        try:
            async with asyncio.timeout(self.timeout):
                if not await asyncio.to_thread(self.budget.reserve, horizon_seconds=self.timeout):
                    return JuryVerdict(Decision.ABSTAIN, JurySource.BUDGET_EXHAUSTED)
                payload = evidence.wire()
                findings = await asyncio.gather(
                    self._role(self.models[0], _ROLES[0], Finding, payload),
                    self._role(self.models[1], _ROLES[1], Finding, payload),
                    return_exceptions=True,
                )
                if (any(isinstance(item, BaseException) for item in findings)
                        or not await asyncio.to_thread(self.budget.available)):
                    return JuryVerdict(Decision.ABSTAIN, JurySource.UNAVAILABLE)
                verdict = await self._role(
                    self.models[2], "Judge: weigh the prosecutor and defense findings.", Decision,
                    {"evidence": payload, "prosecutor": findings[0].value, "defense": findings[1].value},
                )
        except (TimeoutError, ClientError, sqlite3.Error, ValueError, KeyError, IndexError, TypeError):
            return JuryVerdict(Decision.ABSTAIN, JurySource.UNAVAILABLE)
        return JuryVerdict(verdict, JurySource.OPENROUTER)


async def read_json(stream, max_bytes: int) -> object:
    body = bytearray()
    async for chunk in stream.iter_chunked(4096):
        body.extend(chunk)
        if len(body) > max_bytes:
            raise ValueError("response exceeds byte limit")
    try:
        return json.loads(body)
    except RecursionError as error:
        raise ValueError("response JSON is too deeply nested") from error


class OfflineJury:
    async def deliberate(self, evidence: Evidence) -> JuryVerdict:
        return JuryVerdict(Decision.ABSTAIN, JurySource.OFFLINE)
