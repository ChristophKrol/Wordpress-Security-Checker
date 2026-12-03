"""HTTP layer of the VulLink Check API.

    GET  /v1/health   liveness, no authentication, reveals nothing
    GET  /v1/status   authenticated: version, data sources and their last sync, ruleset size
    POST /v1/check    authenticated: body = inventory (vullink-inventory/1), response = vullink-check/1

Every authenticated request needs 'Authorization: Bearer <token>'. Requests are size-limited, rate-limited
per client, and the number of parallel checks is capped. Inventory contents are never logged.
"""
import json
import logging
import threading
import time
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from neo4j.exceptions import ServiceUnavailable, SessionExpired

from wpcrawler.rules import engine as rules

from . import __version__, service
from .auth import RateLimiter, client_for
from .config import Settings

log = logging.getLogger("vullink_checker")
# Neo4j notifications quote the whole query, which contains the checked site's component names.
logging.getLogger("neo4j.notifications").setLevel(logging.ERROR)


def create_app(settings: Optional[Settings] = None, client=None) -> FastAPI:
    settings = settings or Settings.from_env()
    if client is None:
        from .db import Neo4jClient
        client = Neo4jClient(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)
    ruleset = rules.load(settings.rules_file)          # fail at startup, not per request
    limiter = RateLimiter(settings.rate_per_minute)
    slots = threading.BoundedSemaphore(settings.max_concurrent)
    sources_cache = {"at": None, "value": []}

    if not settings.tokens:
        log.warning("CHECKER_TOKENS is empty: every authenticated request will be refused")

    app = FastAPI(title="VulLink Check API", version=__version__,
                  docs_url="/docs" if settings.docs else None, redoc_url=None,
                  openapi_url="/openapi.json" if settings.docs else None)

    def authenticate(request: Request) -> str:
        name = client_for(request.headers.get("authorization"), settings.tokens)
        if not name:
            raise HTTPException(401, "missing or invalid token", headers={"WWW-Authenticate": "Bearer"})
        if not limiter.allow(name):
            raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": "60"})
        return name

    def data_sources():
        if sources_cache["at"] is None or time.monotonic() - sources_cache["at"] > 300:
            try:
                sources_cache["value"] = [
                    {"name": r["name"], "lastSync": str(r["lastSync"]) if r.get("lastSync") else None}
                    for r in client.query("MATCH (s:DataSource) RETURN s.name AS name, s.lastSync AS lastSync "
                                          "ORDER BY name")]
                sources_cache["at"] = time.monotonic()
            except Exception as exc:
                log.warning("could not read data sources: %s", exc)
        return sources_cache["value"]

    async def read_body(request: Request) -> bytes:
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > settings.max_body_bytes:
            raise HTTPException(413, f"inventory larger than {settings.max_body_bytes} bytes")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > settings.max_body_bytes:
                raise HTTPException(413, f"inventory larger than {settings.max_body_bytes} bytes")
        return bytes(body)

    @app.get("/v1/health")
    def health():
        return {"status": "ok"}

    @app.get("/v1/status")
    def status(request: Request):
        authenticate(request)
        return {"version": __version__, "resultSchema": service.RESULT_SCHEMA,
                "inventorySchema": "vullink-inventory/1", "rules": len(ruleset), "dataSources": data_sources()}

    @app.post("/v1/check")
    async def check(request: Request):
        name = authenticate(request)
        if "json" not in request.headers.get("content-type", ""):
            raise HTTPException(415, "send the inventory as application/json")
        raw = await read_body(request)
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(400, "body is not valid JSON") from None
        if not isinstance(data, dict):
            raise HTTPException(422, "inventory must be a JSON object")
        if service.count_items(data) > settings.max_components:
            raise HTTPException(413, f"more than {settings.max_components} components/libraries")
        if not slots.acquire(timeout=30):
            raise HTTPException(503, "busy, try again later", headers={"Retry-After": "30"})
        try:
            # matching is blocking I/O; run it off the event loop
            from starlette.concurrency import run_in_threadpool
            result = await run_in_threadpool(service.check, data, client, ruleset, data_sources())
        except service.InventoryError as exc:
            raise HTTPException(422, str(exc)) from None
        except (ServiceUnavailable, SessionExpired, ConnectionError):
            log.warning("database unavailable during check by %s", name)
            raise HTTPException(503, "vulnerability database unavailable, try again later",
                                headers={"Retry-After": "60"}) from None
        finally:
            slots.release()
        s = result["summary"]
        log.info("check by %s: %d components, %d vulnerable, %d findings, %d ms", name, s["components"],
                 s["vulnerableComponents"], sum(s["findings"].values()), result["durationMs"])
        return JSONResponse(result)

    @app.exception_handler(Exception)
    async def internal_error(request: Request, exc: Exception):   # no stack traces or data in responses
        log.exception("unhandled error on %s", request.url.path)
        return JSONResponse({"detail": "internal error"}, status_code=500)

    return app
