"""읽기 전용 웹 화면 (인시던트 목록·상세).

보안 전제 (ADR-0026): 인증이 없으므로 127.0.0.1에만 게시한다. GET만 제공하고 데이터를 바꾸지 않는다.
- DB는 읽기 전용(`mode=ro`)으로 연다.
- Host 헤더를 검증한다 (DNS rebinding 방어).
- 템플릿은 자동 이스케이프, JavaScript 없음, 엄격한 CSP.
"""

import json
import os
import re
import sqlite3
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

from psoc.correlate import SEVERITY_ORDER
from psoc.report import event_summary, sorted_incidents
from psoc.store import Store
from psoc.web.summary import analyze, detail_fields, fmt_duration

HERE = Path(__file__).parent
INCIDENT_ID = re.compile(r"^inc-[0-9a-f]{12}$")
DEFAULT_HOSTS = ["127.0.0.1", "localhost"]

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _group_matches(matches) -> list[dict]:
    """같은 지표의 일치를 한 줄로 묶어 보여 준다."""
    grouped: dict[tuple, dict] = defaultdict(lambda: {"count": 0, "fields": set()})
    for m in matches:
        g = grouped[(m["indicator"], m["indicator_type"], m["source"], m["description"])]
        g["count"] += 1
        g["fields"].add(m["field"])
    return [
        {
            "indicator": k[0],
            "type": k[1],
            "source": k[2],
            "description": k[3],
            "count": v["count"],
            "fields": sorted(v["fields"]),
        }
        for k, v in sorted(grouped.items())
    ]


def create_app(db_path: str | Path, allowed_hosts: list[str] | None = None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts or DEFAULT_HOSTS)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")  # .html은 자동 이스케이프

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers[k] = v
        return response

    def get_store() -> Iterator[Store]:
        try:
            store = Store.open_readonly(db_path)
            store.conn.execute("SELECT 1 FROM incidents LIMIT 1")
        except sqlite3.Error:
            raise HTTPException(status_code=503, detail="데이터베이스를 열 수 없다") from None
        try:
            yield store
        finally:
            store.close()

    StoreDep = Annotated[Store, Depends(get_store)]

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/", include_in_schema=False)
    def index():
        return RedirectResponse("/incidents")

    @app.get("/incidents")
    def incidents(request: Request, store: StoreDep, severity: str | None = None):
        all_rows = sorted_incidents(store.list_incidents())
        counts = {
            s: sum(1 for i in all_rows if i["severity"] == s) for s in reversed(SEVERITY_ORDER)
        }  # 높은 심각도부터
        active = severity if severity in SEVERITY_ORDER else None  # 알 수 없는 값은 무시한다
        items = []
        for i in all_rows:
            if active and i["severity"] != active:
                continue
            info = analyze(i["client_ip"], store.incident_events(i["incident_id"]))
            items.append(
                {
                    "inc": i,
                    "duration": fmt_duration(i["start_at"], i["end_at"]),
                    "rules": [r["msg"] for r in info["rules"]],
                    "targets": (info["domains"] + info["peers"])[:4],
                }
            )
        context = {
            "items": items,
            "total": len(all_rows),
            "counts": {k: v for k, v in counts.items() if v},
            "active": active,
        }
        return templates.TemplateResponse(request, "incidents.html", context)

    @app.get("/incidents/{incident_id}")
    def incident(request: Request, incident_id: str, store: StoreDep):
        if not INCIDENT_ID.match(incident_id):
            raise HTTPException(status_code=404, detail="인시던트를 찾을 수 없다")
        inc = store.get_incident(incident_id)
        if inc is None:
            raise HTTPException(status_code=404, detail="인시던트를 찾을 수 없다")
        rows = store.incident_events(incident_id)
        events = [{"row": e, "summary": event_summary(e), "fields": detail_fields(e)} for e in rows]
        context = {
            "inc": inc,
            "duration": fmt_duration(inc["start_at"], inc["end_at"]),
            "info": analyze(inc["client_ip"], rows),
            "reasons": json.loads(inc["reasons"]),
            "events": events,
            "matches": _group_matches(store.incident_matches(incident_id)),
        }
        return templates.TemplateResponse(request, "incident.html", context)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return templates.TemplateResponse(
            request,
            "error.html",
            {"status": exc.status_code, "detail": exc.detail},
            exc.status_code,
        )

    return app


def create_app_from_env() -> FastAPI:
    """uvicorn --factory 진입점. PSOC_DB(DB 경로)와 PSOC_ALLOWED_HOSTS(쉼표 구분)를 읽는다."""
    hosts = os.environ.get("PSOC_ALLOWED_HOSTS")
    return create_app(
        os.environ.get("PSOC_DB", "/data/psoc.sqlite3"),
        [h.strip() for h in hosts.split(",")] if hosts else None,
    )
