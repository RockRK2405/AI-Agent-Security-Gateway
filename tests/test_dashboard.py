"""Dashboard: login, CSRF, escaping of attacker-controlled content, security headers."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.repository import Repository
from dashboard.app import DashboardSettings, create_app
from dashboard.security import hash_password, verify_password

PASSWORD = "correct horse battery staple"
XSS = "<script>alert(1)</script><img src=x onerror=alert(2)>"


@pytest.fixture(scope="module")
def pw_hash() -> str:
    return hash_password(PASSWORD)


@pytest.fixture
def setup(tmp_path: Path, pw_hash: str) -> tuple[TestClient, Repository]:
    db = tmp_path / "dash.db"
    settings = DashboardSettings(
        db_path=str(db),
        admin_user="admin",
        admin_password_hash=pw_hash,
        secret_key="test-secret-key-0123456789abcdef",
        results_dir=str(tmp_path / "results"),
    )
    return TestClient(create_app(settings)), Repository(db)


def csrf_from(html: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m
    return m.group(1)


def login(client: TestClient) -> str:
    token = csrf_from(client.get("/login").text)
    r = client.post(
        "/login",
        data={"username": "admin", "password": PASSWORD, "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    return csrf_from(client.get("/").text)


def test_password_hashing() -> None:
    h = hash_password("pw")
    assert verify_password("pw", h) and not verify_password("pw2", h)
    assert not verify_password("pw", "garbage") and not verify_password("pw", "md5:x:y:z:a:b")


def test_hash_survives_env_file_quoting() -> None:
    assert "$" not in hash_password("pw")


def test_pages_require_login(setup: tuple[TestClient, Repository]) -> None:
    client, _ = setup
    for path in [
        "/",
        "/partials/events",
        "/partials/approvals",
        "/sessions",
        "/pins",
        "/audit",
        "/benchmarks",
        "/sessions/x",
    ]:
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login", path


def test_htmx_unauthenticated_gets_redirect_header(setup: tuple[TestClient, Repository]) -> None:
    client, _ = setup
    r = client.get("/partials/events", headers={"HX-Request": "true"})
    assert r.status_code == 401 and r.headers["HX-Redirect"] == "/login"


def test_login_requires_csrf_and_password(setup: tuple[TestClient, Repository]) -> None:
    client, _ = setup
    client.get("/login")
    r = client.post("/login", data={"username": "admin", "password": PASSWORD})
    assert r.status_code == 403
    token = csrf_from(client.get("/login").text)
    r = client.post("/login", data={"username": "admin", "password": "wrong", "csrf_token": token})
    assert "Invalid username or password" in r.text
    r = client.post("/login", data={"username": "root", "password": PASSWORD, "csrf_token": token})
    assert "Invalid username or password" in r.text


def test_csrf_token_rotates_on_login(setup: tuple[TestClient, Repository]) -> None:
    client, _ = setup
    before = csrf_from(client.get("/login").text)
    after = login(client)
    assert before != after


def _pending(repo: Repository) -> str:
    return repo.create_approval(
        binding="b" * 64,
        agent_id="demo-agent",
        session_id="s1",
        tool="send_email",
        args_redacted={"to": [XSS], "body": XSS},
        reasons=["recipient_not_allowlisted"],
        ttl_s=60,
    )


def test_approve_requires_csrf(setup: tuple[TestClient, Repository]) -> None:
    client, repo = setup
    token = login(client)
    aid = _pending(repo)
    assert client.post(f"/approvals/{aid}/approve").status_code == 403
    assert (
        client.post(f"/approvals/{aid}/approve", headers={"X-CSRF-Token": "forged"}).status_code
        == 403
    )
    assert repo.get_approval(aid).status == "pending"  # type: ignore[union-attr]
    r = client.post(f"/approvals/{aid}/approve", headers={"X-CSRF-Token": token})
    assert r.status_code == 200
    approval = repo.get_approval(aid)
    assert approval is not None and approval.status == "approved"
    assert approval.decided_by == "admin"


def test_cross_site_post_without_session_is_rejected(
    setup: tuple[TestClient, Repository],
) -> None:
    client, repo = setup
    aid = _pending(repo)
    r = client.post(
        f"/approvals/{aid}/approve", headers={"X-CSRF-Token": "x"}, follow_redirects=False
    )
    assert r.status_code == 303
    assert repo.get_approval(aid).status == "pending"  # type: ignore[union-attr]


def test_attacker_content_is_escaped_everywhere(setup: tuple[TestClient, Repository]) -> None:
    client, repo = setup
    login(client)
    _pending(repo)
    repo.append_audit(
        {
            "kind": "result",
            "agent_id": "demo-agent",
            "session_id": "s1",
            "tool": XSS,
            "args": {"x": XSS},
            "preview": XSS,
            "decision": {"action": "allow", "reasons": [XSS]},
        }
    )
    repo.record_pending_pin("evil_tool", "c" * 64, {"name": "evil_tool", "description": XSS})
    for path in ["/partials/approvals", "/partials/events", "/sessions/s1", "/pins"]:
        html = client.get(path).text
        assert "<script>alert(1)" not in html, path
        assert "<img src=x" not in html, path
        assert "&lt;script&gt;" in html, path


def test_security_headers(setup: tuple[TestClient, Repository]) -> None:
    client, _ = setup
    r = client.get("/login")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert r.headers["x-frame-options"] == "DENY"
    cookie = r.headers.get("set-cookie", "")
    assert "samesite=strict" in cookie.lower() and "httponly" in cookie.lower()


def test_logout_requires_csrf(setup: tuple[TestClient, Repository]) -> None:
    client, _ = setup
    token = login(client)
    assert client.post("/logout").status_code == 403
    client.post("/logout", data={"csrf_token": token})
    assert client.get("/", follow_redirects=False).status_code == 303
