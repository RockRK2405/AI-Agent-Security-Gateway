"""AgentWarden dashboard: live events, approval queue, session timelines, pins, benchmarks.

Everything shown here can contain attacker-controlled text (tool arguments and results),
so templates rely on Jinja2 autoescaping and never mark tool data as safe.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from core.audit import verify_chain
from core.repository import Repository
from dashboard.security import (
    SecurityHeaders,
    csrf_ok,
    hash_password,
    new_csrf_token,
    verify_password,
)

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class DashboardSettings:
    db_path: str
    admin_user: str
    admin_password_hash: str
    secret_key: str
    results_dir: str = "results"
    secure_cookies: bool = False

    @classmethod
    def from_env(cls) -> DashboardSettings:
        missing = [
            k
            for k in ("DASHBOARD_ADMIN_PASSWORD_HASH", "DASHBOARD_SECRET_KEY")
            if not os.environ.get(k)
        ]
        if missing:
            raise SystemExit(f"missing required settings: {', '.join(missing)} (see .env.example)")
        return cls(
            db_path=os.environ.get("AGENTWARDEN_DB", "data/agentwarden.db"),
            admin_user=os.environ.get("DASHBOARD_ADMIN_USER", "admin"),
            admin_password_hash=os.environ["DASHBOARD_ADMIN_PASSWORD_HASH"],
            secret_key=os.environ["DASHBOARD_SECRET_KEY"],
            results_dir=os.environ.get("RESULTS_DIR", "results"),
            secure_cookies=os.environ.get("DASHBOARD_SECURE_COOKIES") == "1",
        )


def _fmt_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def create_app(settings: DashboardSettings) -> FastAPI:
    repo = Repository(settings.db_path)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    templates = Jinja2Templates(directory=str(HERE / "templates"))  # autoescape on for .html
    templates.env.filters["ts"] = _fmt_ts
    templates.env.filters["pretty"] = lambda v: json.dumps(v, indent=2, ensure_ascii=False)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
    app.add_middleware(SecurityHeaders)
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        session_cookie="aw_session",
        same_site="strict",
        https_only=settings.secure_cookies,
        max_age=8 * 3600,
    )

    # ---- helpers --------------------------------------------------------------------
    def csrf_token(request: Request) -> str:
        token = request.session.get("csrf")
        if not token:
            token = new_csrf_token()
            request.session["csrf"] = token
        return str(token)

    def require_user(request: Request) -> str:
        user = request.session.get("user")
        if not user:
            raise HTTPException(status_code=303, headers={"Location": "/login"})
        return str(user)

    async def require_csrf(request: Request) -> None:
        given = request.headers.get("x-csrf-token")
        if given is None:
            form = await request.form()
            value = form.get("csrf_token")
            given = value if isinstance(value, str) else None
        if not csrf_ok(request.session.get("csrf"), given):
            raise HTTPException(status_code=403, detail="CSRF check failed")

    def render(request: Request, name: str, **ctx: Any) -> HTMLResponse:
        ctx.setdefault("user", request.session.get("user"))
        ctx["csrf_token"] = csrf_token(request)
        return templates.TemplateResponse(request, name, ctx)

    # ---- auth -----------------------------------------------------------------------
    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request) -> HTMLResponse:
        return render(request, "login.html", error=None)

    @app.post("/login", response_model=None)
    async def login(
        request: Request, username: str = Form(...), password: str = Form(...)
    ) -> Response:
        await require_csrf(request)
        user_ok = csrf_ok(settings.admin_user, username)
        pass_ok = verify_password(password, settings.admin_password_hash)
        if not (user_ok and pass_ok):
            return render(request, "login.html", error="Invalid username or password")
        request.session.clear()  # new session on login (no fixation)
        request.session["user"] = username
        csrf_token(request)
        return RedirectResponse("/", status_code=303)

    @app.post("/logout")
    async def logout(request: Request) -> RedirectResponse:
        await require_csrf(request)
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    # ---- pages ----------------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        require_user(request)
        return render(request, "index.html")

    @app.get("/partials/events", response_class=HTMLResponse)
    def events(request: Request) -> HTMLResponse:
        require_user(request)
        return render(request, "_events.html", events=repo.recent_audit(limit=50))

    @app.get("/partials/approvals", response_class=HTMLResponse)
    def approvals(request: Request) -> HTMLResponse:
        require_user(request)
        pending = [a for a in repo.list_approvals("pending") if a.expires_at > time.time()]
        return render(request, "_approvals.html", approvals=pending, now=time.time())

    @app.post("/approvals/{approval_id}/{verdict}", response_class=HTMLResponse)
    async def decide(request: Request, approval_id: str, verdict: str) -> HTMLResponse:
        user = require_user(request)
        await require_csrf(request)
        if verdict not in ("approve", "deny"):
            raise HTTPException(status_code=404)
        repo.decide_approval(approval_id, verdict == "approve", decided_by=user)
        return approvals(request)

    @app.get("/sessions", response_class=HTMLResponse)
    def sessions(request: Request) -> HTMLResponse:
        require_user(request)
        return render(request, "sessions.html", sessions=repo.list_sessions())

    @app.get("/sessions/{session_id}", response_class=HTMLResponse)
    def timeline(request: Request, session_id: str) -> HTMLResponse:
        require_user(request)
        events = list(reversed(repo.recent_audit(limit=500, session_id=session_id)))
        return render(request, "timeline.html", session_id=session_id, events=events)

    @app.get("/pins", response_class=HTMLResponse)
    def pins(request: Request) -> HTMLResponse:
        require_user(request)
        return render(request, "pins.html", pins=repo.list_pins())

    @app.post("/pins/{tool}/{digest}/{verdict}")
    async def decide_pin(request: Request, tool: str, digest: str, verdict: str) -> Response:
        user = require_user(request)
        await require_csrf(request)
        if verdict == "approve":
            repo.approve_pin(tool, digest, decided_by=user)
        elif verdict == "reject":
            repo.reject_pin(tool, digest, decided_by=user)
        else:
            raise HTTPException(status_code=404)
        return RedirectResponse("/pins", status_code=303)

    @app.get("/audit", response_class=HTMLResponse)
    def audit(request: Request) -> HTMLResponse:
        require_user(request)
        return render(request, "audit.html", report=verify_chain(repo.iter_audit()))

    @app.get("/benchmarks", response_class=HTMLResponse)
    def benchmarks(request: Request) -> HTMLResponse:
        require_user(request)
        summaries = []
        for path in sorted(Path(settings.results_dir).glob("*/summary.json")):
            try:
                summaries.append({"name": path.parent.name, "data": json.loads(path.read_text())})
            except (OSError, ValueError):
                continue
        return render(request, "benchmarks.html", summaries=summaries)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> Response:
        if exc.status_code == 303:
            if request.headers.get("hx-request"):
                return Response(status_code=401, headers={"HX-Redirect": "/login"})
            return RedirectResponse("/login", status_code=303)
        return HTMLResponse(f"<h1>{exc.status_code}</h1>", status_code=exc.status_code)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentWarden dashboard")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("hash-password", help="print a scrypt hash for DASHBOARD_ADMIN_PASSWORD_HASH")
    serve = sub.add_parser("serve")
    serve.add_argument("--host", default=os.environ.get("DASHBOARD_HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int, default=int(os.environ.get("DASHBOARD_PORT", "8080")))
    args = parser.parse_args()
    if args.cmd == "hash-password":
        print(hash_password(getpass.getpass("New dashboard password: ")))
        return
    import uvicorn

    host = getattr(args, "host", "127.0.0.1")
    port = getattr(args, "port", 8080)
    uvicorn.run(create_app(DashboardSettings.from_env()), host=host, port=port)


if __name__ == "__main__":
    main()
