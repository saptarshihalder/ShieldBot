"""Supervised release for fixed public requests declared by an operator."""
from __future__ import annotations

import time
from typing import Iterable, Mapping
from urllib.parse import urlsplit
from uuid import uuid4

from aiohttp import ClientSession, ClientTimeout

from .offline_replay import Route


class EgressBroker:
    """Hold route names only and issue fresh HEAD requests after review."""

    def __init__(self, routes: Mapping[Route, str]) -> None:
        self._routes = dict(routes)
        self._pending: dict[str, tuple[float, tuple[Route, ...]]] = {}
        for route, url in self._routes.items():
            target = urlsplit(url)
            if (type(route) is not Route or route is Route.UNKNOWN
                    or target.scheme != "https" or not target.hostname
                    or target.username is not None or target.password is not None
                    or target.query or target.fragment):
                raise ValueError("configure fixed HTTPS destinations without credentials or query strings")

    def stage(self, routes: Iterable[Route]) -> str | None:
        requested = tuple(routes)
        if (len(requested) > len(self._routes)
                or any(type(route) is not Route or route not in self._routes for route in requested)
                or len(set(requested)) != len(requested)):
            raise ValueError("only configured named routes can be staged")
        if not requested:
            return None
        now = time.monotonic()
        self._pending = {key: entry for key, entry in self._pending.items() if entry[0] > now}
        if len(self._pending) >= 64:
            raise ValueError("too many unreviewed requests")
        token = uuid4().hex
        self._pending[token] = (now + 300, requested)
        return token

    def inspect(self, token: str) -> tuple[tuple[str, str], ...]:
        expires, routes = self._pending[token]
        if expires <= time.monotonic():
            raise PermissionError("review ticket expired")
        return tuple((route.value, self._routes[route]) for route in routes)

    async def approve(self, token: str) -> dict[str, int]:
        """Explicit reviewer action. Tickets are single-use, including on failure."""
        reviewed = self.inspect(token)
        del self._pending[token]
        statuses = {}
        async with ClientSession(trust_env=False, timeout=ClientTimeout(total=5)) as session:
            for route, url in reviewed:
                async with session.head(url, allow_redirects=False) as response:
                    statuses[route] = response.status
        return statuses
