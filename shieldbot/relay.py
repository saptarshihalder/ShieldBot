"""Mutual-TLS jury transport for an operator-managed router or Pi."""
from __future__ import annotations

import argparse
import ipaddress
import os
import ssl
from pathlib import Path

from aiohttp import ClientError, ClientSession, ClientTimeout, web

from .openrouter_jury import (
    Decision, Jury, JurySource, JuryVerdict, OpenRouterAdversarialJury, RequestBudget, read_json,
)
from .semantic_hasher import Evidence

MAX_RELAY_BODY = 8192
JURY_PATH = "/v1/jury"


class RelayJury:
    def __init__(self, address: str, port: int, *, ca: str, cert: str, key: str,
                 timeout_seconds: float = 15) -> None:
        ip = ipaddress.ip_address(address)
        if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id:
            raise ValueError("a scoped IPv6 relay address is unsupported")
        if not 0 < timeout_seconds <= 60 or not 1 <= port <= 65535:
            raise ValueError("invalid relay port or timeout")
        host = f"[{ip}]" if ip.version == 6 else str(ip)
        self.url = f"https://{host}:{port}{JURY_PATH}"
        self.ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ssl.load_verify_locations(cafile=ca)
        self.ssl.load_cert_chain(cert, key)
        self.timeout = ClientTimeout(total=timeout_seconds)

    async def deliberate(self, evidence: Evidence) -> JuryVerdict:
        try:
            async with ClientSession(timeout=self.timeout, trust_env=False) as session:
                async with session.post(self.url, json=evidence.wire(), ssl=self.ssl,
                                        allow_redirects=False) as response:
                    if response.status != 200:
                        raise ValueError("relay unavailable")
                    result = await read_json(response.content, MAX_RELAY_BODY)
            if type(result) is not dict or set(result) != {"verdict", "source"}:
                raise ValueError("invalid relay response schema")
            upstream = JurySource(result["source"])
            verdict = Decision(result["verdict"])
            source = JurySource.RELAY if upstream is JurySource.OPENROUTER else upstream
            if source is not JurySource.RELAY and verdict is not Decision.ABSTAIN:
                raise ValueError("relay returned inconsistent verdict")
            return JuryVerdict(verdict, source)
        except (TimeoutError, ClientError, ValueError):
            return JuryVerdict(Decision.ABSTAIN, JurySource.UNAVAILABLE)


def create_app(jury: Jury) -> web.Application:
    async def assess(request: web.Request) -> web.Response:
        try:
            peer = request.transport.get_extra_info("peercert")
            if not peer:
                raise web.HTTPUnauthorized()
            evidence = Evidence.from_wire(await request.json())
        except (ValueError, TypeError, RecursionError) as error:
            raise web.HTTPBadRequest(text="Invalid evidence schema") from error
        return web.json_response((await jury.deliberate(evidence)).wire())

    app = web.Application(client_max_size=MAX_RELAY_BODY)
    app.router.add_post(JURY_PATH, assess)
    return app


def server_tls(ca: str, cert: str, key: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    context.load_verify_locations(cafile=ca)
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, type=ipaddress.ip_address)
    parser.add_argument("--port", type=int, default=9443)
    for option in ("ca", "cert", "key"):
        parser.add_argument(f"--{option}", required=True)
    parser.add_argument("--budget-db", type=Path, required=True)
    parser.add_argument("--per-minute", type=int, default=20)
    parser.add_argument("--per-day", type=int, default=50)
    parser.add_argument("--models", nargs=3, required=True, metavar=("PROSECUTOR", "DEFENSE", "JUDGE"))
    args = parser.parse_args()
    api_key = os.environ.get("OPENROUTER_API_KEY")
    if not api_key:
        parser.error("set OPENROUTER_API_KEY on the relay")
    jury = OpenRouterAdversarialJury(api_key=api_key, models=tuple(args.models),
                                    budget=RequestBudget(args.budget_db, per_minute=args.per_minute,
                                                         per_day=args.per_day))
    web.run_app(create_app(jury), host=str(args.bind), port=args.port, access_log=None,
                ssl_context=server_tls(args.ca, args.cert, args.key))


if __name__ == "__main__":
    main()
