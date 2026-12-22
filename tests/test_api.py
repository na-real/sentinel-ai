"""Tests for the thin, hardened FastAPI adapter."""

import asyncio
import json
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sec_review import __version__
from sec_review.api import ApiSettings, create_app
from sec_review.rules import REDACTION_MARKER


def test_health_endpoint_is_minimal() -> None:
    client = TestClient(create_app(ApiSettings(require_auth=False)))
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "version": __version__}


def test_inline_scan_vulnerable_and_clean_with_secret_redaction() -> None:
    client = TestClient(create_app(ApiSettings(require_auth=False)))
    secret = "sk-" + "api-1234567890abcdef12345678"

    vuln_resp = client.post(
        "/scan",
        json={
            "files": [
                {"relative_path": "app.py", "content": "eval(user_input)\n"},
                {"relative_path": "cfg.py", "content": f'API_KEY = "{secret}"\n'},
            ]
        },
    )
    assert vuln_resp.status_code == 200
    body = vuln_resp.json()
    assert body["report"]["target"] == "inline"
    assert body["report"]["files_scanned"] == 2
    assert body["report"]["total_findings"] == 2
    assert secret not in vuln_resp.text
    assert REDACTION_MARKER in vuln_resp.text

    clean_resp = client.post(
        "/scan",
        json={"files": [{"relative_path": "safe.py", "content": "x = 1 + 2\n"}]},
    )
    assert clean_resp.status_code == 200
    assert clean_resp.json()["report"]["total_findings"] == 0


def test_api_authentication_fails_closed_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SEC_REVIEW_API_KEY", raising=False)
    monkeypatch.delenv("SEC_REVIEW_ALLOW_UNAUTHENTICATED", raising=False)

    with pytest.raises(ValueError, match="SEC_REVIEW_API_KEY"):
        ApiSettings()
    with pytest.raises(ValueError, match="SEC_REVIEW_API_KEY"):
        create_app()

    # Contradictory or invalid env configurations fail safely
    monkeypatch.setenv("SEC_REVIEW_ALLOW_UNAUTHENTICATED", "yes")
    with pytest.raises(ValueError, match="Invalid SEC_REVIEW_ALLOW_UNAUTHENTICATED"):
        ApiSettings.from_env()

    monkeypatch.setenv("SEC_REVIEW_ALLOW_UNAUTHENTICATED", "1")
    monkeypatch.setenv("SEC_REVIEW_API_KEY", "secret-123")
    with pytest.raises(ValueError, match="Contradictory"):
        ApiSettings.from_env()

    # Explicit local-dev opt-out permits requests when no key is set
    monkeypatch.delenv("SEC_REVIEW_API_KEY", raising=False)
    dev_client = TestClient(create_app(ApiSettings.from_env()))
    dev_res = dev_client.post(
        "/scan",
        json={"files": [{"relative_path": "a.py", "content": "x = 1\n"}]},
    )
    assert dev_res.status_code == 200


def test_api_authentication_from_env_and_key_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SEC_REVIEW_ALLOW_UNAUTHENTICATED", raising=False)
    monkeypatch.setenv("SEC_REVIEW_API_KEY", "test-secret-key-999")
    settings = ApiSettings.from_env()
    assert settings.require_auth is True
    client = TestClient(create_app(settings))

    missing = client.post(
        "/scan",
        json={"files": [{"relative_path": "a.py", "content": "x = 1\n"}]},
    )
    assert missing.status_code == 401

    invalid = client.post(
        "/scan",
        headers={"X-API-Key": "wrong-key"},
        json={"files": [{"relative_path": "a.py", "content": "x = 1\n"}]},
    )
    assert invalid.status_code == 403
    assert "test-secret-key-999" not in invalid.text

    valid = client.post(
        "/scan",
        headers={"X-API-Key": "test-secret-key-999"},
        json={"files": [{"relative_path": "a.py", "content": "x = 1\n"}]},
    )
    assert valid.status_code == 200


def test_oversized_request_and_inline_aggregate_limits() -> None:
    client = TestClient(create_app(ApiSettings(require_auth=False, max_request_bytes=120)))
    oversized = client.post(
        "/scan",
        json={"files": [{"relative_path": "a.py", "content": "x = 1\n" * 40}]},
    )
    assert oversized.status_code == 413

    agg_client = TestClient(
        create_app(
            ApiSettings(require_auth=False, max_request_bytes=10_000, max_inline_total_bytes=20)
        )
    )
    agg_over = agg_client.post(
        "/scan",
        json={
            "files": [
                {"relative_path": "a.py", "content": "x" * 15},
                {"relative_path": "b.py", "content": "y" * 15},
            ]
        },
    )
    assert agg_over.status_code == 413


def test_streaming_chunked_request_without_content_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sec_review.api.app as api_app

    scan_calls = 0
    orig_scan = api_app.scan

    def spy_scan(cfg):
        nonlocal scan_calls
        scan_calls += 1
        return orig_scan(cfg)

    monkeypatch.setattr(api_app, "scan", spy_scan)

    app = create_app(ApiSettings(require_auth=False, max_request_bytes=120))

    async def send_chunked_post(chunks: list[bytes]) -> tuple[int, bytes]:
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "path": "/scan",
            "raw_path": b"/scan",
            "query_string": b"",
            "headers": [(b"content-type", b"application/json")],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }
        chunk_iter = iter(chunks)

        async def receive():
            try:
                data = next(chunk_iter)
                more = True
            except StopIteration:
                data = b""
                more = False
            return {"type": "http.request", "body": data, "more_body": more}

        status_code = 0
        body_parts: list[bytes] = []

        async def send(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
            elif message["type"] == "http.response.body":
                body_parts.append(message.get("body", b""))

        await app(scope, receive, send)
        return status_code, b"".join(body_parts)

    # Multi-chunk streamed body exceeding 120 bytes returns 413 and never invokes engine.scan
    big_payload = json.dumps({"files": [{"relative_path": "a.py", "content": "x" * 200}]}).encode()
    mid = len(big_payload) // 2
    status_over, _ = asyncio.run(send_chunked_post([big_payload[:mid], big_payload[mid:]]))
    assert status_over == 413
    assert scan_calls == 0

    # Multi-chunk streamed body within 120 bytes succeeds
    small_payload = json.dumps({"files": [{"relative_path": "a.py", "content": "x = 1"}]}).encode()
    s_mid = len(small_payload) // 2
    status_ok, raw_ok = asyncio.run(
        send_chunked_post([small_payload[:s_mid], small_payload[s_mid:]])
    )
    assert status_ok == 200
    assert scan_calls == 1
    assert json.loads(raw_ok)["report"]["files_scanned"] == 1


def test_filesystem_allowlist_missing_target_and_symlink_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (allowed / "vuln.py").write_text("eval('1')\n", encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("eval('2')\n", encoding="utf-8")

    # Disabled by default when allowed_roots=()
    disabled_client = TestClient(create_app(ApiSettings(require_auth=False)))
    res_disabled = disabled_client.post("/scan", json={"target": str(allowed)})
    assert res_disabled.status_code == 403

    client = TestClient(create_app(ApiSettings(require_auth=False, allowed_roots=(allowed,))))
    res_ok = client.post("/scan", json={"target": str(allowed)})
    assert res_ok.status_code == 200
    assert res_ok.json()["report"]["total_findings"] == 1
    assert str(tmp_path) not in res_ok.text

    res_outside = client.post("/scan", json={"target": str(outside)})
    assert res_outside.status_code == 403
    assert str(outside) not in res_outside.text

    res_missing = client.post("/scan", json={"target": str(allowed / "missing")})
    assert res_missing.status_code == 404

    symlink_target = allowed / "sym_dir"
    symlink_target.mkdir()
    orig_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self.name == "sym_dir":
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    res_sym = client.post("/scan", json={"target": str(symlink_target)})
    assert res_sym.status_code == 403


def test_inline_path_traversal_and_malformed_json() -> None:
    client = TestClient(create_app(ApiSettings(require_auth=False)))

    for bad_path in ("../escape.py", "/etc/passwd", "dir\\file.py", "C:drive.py"):
        res = client.post(
            "/scan",
            json={"files": [{"relative_path": bad_path, "content": "x = 1\n"}]},
        )
        assert res.status_code == 422

    malformed = client.post(
        "/scan",
        content=b"{not-valid-json",
        headers={"Content-Type": "application/json"},
    )
    assert malformed.status_code == 422


def test_rate_limiting_returns_429() -> None:
    client = TestClient(
        create_app(
            ApiSettings(require_auth=False, rate_limit_requests=2, rate_limit_window_seconds=60.0)
        )
    )
    payload = {"files": [{"relative_path": "a.py", "content": "x = 1\n"}]}
    assert client.post("/scan", json=payload).status_code == 200
    assert client.post("/scan", json=payload).status_code == 200
    limited = client.post("/scan", json=payload)
    assert limited.status_code == 429


def test_temp_directory_cleanup_and_error_sanitization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created_dirs: list[Path] = []
    orig_tempdir = tempfile.TemporaryDirectory

    class TrackingTempDir(orig_tempdir):  # type: ignore[misc, valid-type]
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, **kwargs)
            created_dirs.append(Path(self.name))

    monkeypatch.setattr(tempfile, "TemporaryDirectory", TrackingTempDir)
    client = TestClient(create_app(ApiSettings(require_auth=False)))
    res = client.post(
        "/scan",
        json={"files": [{"relative_path": "a.py", "content": "x = 1\n"}]},
    )
    assert res.status_code == 200
    assert len(created_dirs) == 1
    assert not created_dirs[0].exists()

    import sec_review.api.app as api_app

    def boom(_cfg: object) -> object:
        raise RuntimeError(f"sensitive internal path {tmp_path}")

    monkeypatch.setattr(api_app, "scan", boom)
    err_client = TestClient(
        create_app(ApiSettings(require_auth=False)),
        raise_server_exceptions=False,
    )
    err_res = err_client.post(
        "/scan",
        json={"files": [{"relative_path": "a.py", "content": "x = 1\n"}]},
    )
    assert err_res.status_code == 500
    assert err_res.json() == {"detail": "Internal scan error."}
    assert str(tmp_path) not in err_res.text
    assert len(created_dirs) == 2
    assert not created_dirs[1].exists()


def test_auth_failure_throttling_and_isolated_authenticated_quotas(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SEC_REVIEW_API_KEY", "valid-key-alpha-001")
    settings = ApiSettings(
        api_key="valid-key-alpha-001",
        require_auth=True,
        rate_limit_requests=2,
        auth_rate_limit_requests=2,
        ip_scan_rate_limit_requests=3,
    )
    client = TestClient(create_app(settings))
    payload = {"files": [{"relative_path": "a.py", "content": "x = 1\n"}]}

    # 2 unauthenticated/invalid-key requests fail with 401/403, 3rd is throttled (429)
    assert client.post("/scan", json=payload).status_code == 401
    assert client.post("/scan", headers={"X-API-Key": "wrong"}, json=payload).status_code == 403
    assert client.post("/scan", headers={"X-API-Key": "wrong2"}, json=payload).status_code == 429

    # Valid authenticated client is NOT exhausted by unauthenticated failures below auth limit
    client2 = TestClient(create_app(settings))
    assert client2.post("/scan", json=payload).status_code == 401
    # Valid key still has its full 2-request scan quota!
    headers = {"X-API-Key": "valid-key-alpha-001"}
    assert client2.post("/scan", headers=headers, json=payload).status_code == 200
    assert client2.post("/scan", headers=headers, json=payload).status_code == 200
    assert client2.post("/scan", headers=headers, json=payload).status_code == 429

    # Untrusted X-Forwarded-For cannot bypass auth throttling
    spoof_client = TestClient(create_app(settings))
    assert (
        spoof_client.post(
            "/scan",
            headers={"X-API-Key": "bad", "X-Forwarded-For": "1.2.3.4"},
            json=payload,
        ).status_code
        == 403
    )
    assert (
        spoof_client.post(
            "/scan",
            headers={"X-API-Key": "bad", "X-Forwarded-For": "5.6.7.8"},
            json=payload,
        ).status_code
        == 403
    )
    assert (
        spoof_client.post(
            "/scan",
            headers={"X-API-Key": "bad", "X-Forwarded-For": "9.9.9.9"},
            json=payload,
        ).status_code
        == 429
    )


def test_intermediate_symlink_and_junction_rejected_even_inside_allowed_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    sub = allowed / "sub_link"
    sub.mkdir()
    target_file = sub / "app.py"
    target_file.write_text("x = 1\n", encoding="utf-8")

    orig_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self.name == "sub_link":
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    client = TestClient(create_app(ApiSettings(require_auth=False, allowed_roots=(allowed,))))
    res = client.post("/scan", json={"target": str(target_file)})
    assert res.status_code == 403

    # Traversal with .. to an existing file outside allowed root is rejected with 403
    outside_file = tmp_path / "outside.py"
    outside_file.write_text("x = 1\n", encoding="utf-8")
    res_trav = client.post("/scan", json={"target": str(allowed / ".." / "outside.py")})
    assert res_trav.status_code == 403

    # Traversal with .. re-entering allowed root to an existing file is also rejected with 403
    in_allowed = allowed / "in_allowed.py"
    in_allowed.write_text("x = 1\n", encoding="utf-8")
    res_reenter = client.post(
        "/scan", json={"target": str(allowed / ".." / "allowed" / "in_allowed.py")}
    )
    assert res_reenter.status_code == 403

    # Intermediate Windows junction (when supported) is rejected
    if hasattr(Path, "is_junction"):
        monkeypatch.setattr(Path, "is_symlink", orig_is_symlink)
        orig_is_junction = Path.is_junction

        def fake_is_junction(self: Path) -> bool:
            if self.name == "sub_link":
                return True
            return orig_is_junction(self)

        monkeypatch.setattr(Path, "is_junction", fake_is_junction)
        res_junc = client.post("/scan", json={"target": str(target_file)})
        assert res_junc.status_code == 403


def test_limiter_bounded_memory_and_ip_ceiling() -> None:
    from sec_review.api.security import SlidingWindowRateLimiter

    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60.0, max_clients=2)
    limiter.check("c1")
    limiter.check("c2")
    limiter.check("c3")
    assert len(limiter._buckets) == 2
    assert "c1" not in limiter._buckets

    # IP-level ceiling caps total scans across requests on one IP
    settings = ApiSettings(
        api_key="valid-key-alpha-001",
        require_auth=True,
        rate_limit_requests=5,
        ip_scan_rate_limit_requests=2,
    )
    client = TestClient(create_app(settings))
    payload = {"files": [{"relative_path": "a.py", "content": "x = 1\n"}]}
    assert (
        client.post("/scan", headers={"X-API-Key": "valid-key-alpha-001"}, json=payload).status_code
        == 200
    )
    assert (
        client.post("/scan", headers={"X-API-Key": "valid-key-alpha-001"}, json=payload).status_code
        == 200
    )
    assert (
        client.post("/scan", headers={"X-API-Key": "valid-key-alpha-001"}, json=payload).status_code
        == 429
    )


def test_shared_ip_auth_failure_flood_does_not_block_valid_user() -> None:
    settings = ApiSettings(
        api_key="valid-key-alpha-001",
        require_auth=True,
        rate_limit_requests=2,
        auth_rate_limit_requests=3,
        ip_scan_rate_limit_requests=5,
    )
    client = TestClient(create_app(settings))
    payload = {"files": [{"relative_path": "a.py", "content": "x = 1\n"}]}

    # Three invalid credentials return 403; fourth is throttled with 429
    assert client.post("/scan", headers={"X-API-Key": "bad-1"}, json=payload).status_code == 403
    assert client.post("/scan", headers={"X-API-Key": "bad-2"}, json=payload).status_code == 403
    assert client.post("/scan", headers={"X-API-Key": "bad-3"}, json=payload).status_code == 403
    assert client.post("/scan", headers={"X-API-Key": "bad-4"}, json=payload).status_code == 429

    # Valid credential from the same IP still returns 200 and respects its 2-request scan quota
    valid_headers = {"X-API-Key": "valid-key-alpha-001"}
    assert client.post("/scan", headers=valid_headers, json=payload).status_code == 200
    assert client.post("/scan", headers=valid_headers, json=payload).status_code == 200
    assert client.post("/scan", headers=valid_headers, json=payload).status_code == 429
