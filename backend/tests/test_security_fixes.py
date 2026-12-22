"""Regression tests for security audit fixes F-01 through F-08."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from attacklens import api, api_integrations, api_store, httpc
from attacklens.api_upload import UploadConfig, UploadError, UploadManager
from attacklens.cloud_unpack_env import Acct
from attacklens.cloud_unpack_xml import event_from_string


def test_f01_default_local_roots_exclude_repo_and_secrets(tmp_path: Path) -> None:
    cfg = UploadConfig.from_pipeline({"upload": {}}, repo_root=tmp_path)
    assert cfg.local_roots == [(tmp_path / "data" / "raw").resolve()]

    # Even if an operator configures local_roots=[data], secrets and integrations remain denied.
    (tmp_path / "data" / "secrets").mkdir(parents=True)
    secret_file = tmp_path / "data" / "secrets" / "integrations.json"
    secret_file.write_text('{"entries": {}}', encoding="utf-8")

    (tmp_path / "data" / "integrations").mkdir(parents=True)
    settings_file = tmp_path / "data" / "integrations" / "settings.json"
    settings_file.write_text("{}", encoding="utf-8")

    (tmp_path / "data" / "raw").mkdir(parents=True)
    ok_file = tmp_path / "data" / "raw" / "sample.log"
    ok_file.write_text("hello\n", encoding="utf-8")

    wide_cfg = UploadConfig(
        root=tmp_path / "data" / "raw" / "uploads",
        local_roots=[(tmp_path / "data").resolve()],
    )
    mgr = UploadManager(wide_cfg, repo_root=tmp_path)

    with pytest.raises(UploadError) as exc1:
        mgr.register_local(str(secret_file))
    assert exc1.value.status == 403

    with pytest.raises(UploadError) as exc2:
        mgr.register_local(str(settings_file))
    assert exc2.value.status == 403

    info = mgr.register_local(str(ok_file))
    assert info["files"][0]["name"] == "sample.log"


def test_f02_integrations_rejects_testclient_host_and_allows_8087_and_extra_origins() -> None:
    app = FastAPI()
    app.include_router(api_integrations.create_router(allowed_origins=["http://attacklens.lan:9000"]))

    # Production _client_ok must NOT accept synthetic "testclient" host.
    with TestClient(app) as synthetic:
        assert synthetic.get("/api/integrations/catalog").status_code == 403

    with TestClient(app, client=("127.0.0.1", 50000)) as local:
        assert local.get("/api/integrations/catalog", headers={"Origin": "http://127.0.0.1:8087"}).status_code == 200
        assert local.get("/api/integrations/catalog", headers={"Origin": "http://attacklens.lan:9000"}).status_code == 200
        assert local.get("/api/integrations/catalog", headers={"Origin": "https://evil.example"}).status_code == 403


def test_f03_api_mount_frontend_imports_sys_when_frozen(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    app = FastAPI()
    # Must not raise NameError for missing `sys` import.
    api._mount_frontend(app, dist=tmp_path / "nonexistent")


def test_f04_httpc_blocks_metadata_and_link_local_urls() -> None:
    assert httpc.is_blocked_url("http://169.254.169.254/latest/meta-data/") is not None
    assert httpc.is_blocked_url("http://[::ffff:169.254.169.254]/latest/meta-data/") is not None
    assert httpc.is_blocked_url("http://metadata.google.internal/computeMetadata/v1/") is not None
    assert httpc.is_blocked_url("http://[fe80::1]/") is not None
    assert httpc.is_blocked_url("http://127.0.0.1:9200/") is None
    assert httpc.is_blocked_url("https://splunk.example:8089/") is None


def test_f05_httpc_request_json_enforces_max_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeResp:
        def __init__(self, data: bytes) -> None:
            self._data = data

        def read(self, n: int = -1) -> bytes:
            return self._data if n < 0 else self._data[:n]

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_a: object) -> None:
            pass

    monkeypatch.setattr(httpc, "open_url", lambda *_a, **_kw: _FakeResp(b'{"a":"' + b"x" * 100 + b'"}'))
    with pytest.raises(httpc.HttpError, match="exceeded"):
        httpc.request_json("GET", "https://example.test/api", max_bytes=32)


def test_f06_api_store_rejects_traversal_inc_id(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    (out_dir / "incidents").mkdir(parents=True)
    secret_json = tmp_path / "leak.json"
    secret_json.write_text(json.dumps({"id": "leak", "secret": True}), encoding="utf-8")

    (out_dir / "incidents_index.json").write_text(
        json.dumps([{"id": "../../leak", "risk": 99}]), encoding="utf-8"
    )
    snap = api_store.load_snapshot(out_dir)
    assert snap.count == 0
    assert "../../leak" not in snap.incident_bytes


def test_f07_xml_parser_rejects_doctype() -> None:
    acct = Acct()
    res = event_from_string(
        '<!DOCTYPE foo [<!ENTITY xxe "boom">]><Event><System><EventID>1</EventID></System></Event>',
        None,
        acct,
    )
    assert res is None
    assert acct.failed["xml_doctype_rejected"] == 1


def test_f08_cli_refuses_non_loopback_without_allow_remote() -> None:
    import attacklens_main

    args = SimpleNamespace(host="0.0.0.0", port=8087, allow_remote=False, live=False, watch=None, out=None)
    assert attacklens_main.cmd_serve(args) == 2


def test_security_headers_and_optional_bearer_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    from attacklens.api_guard import BearerAuthGuard, SecurityHeadersMiddleware

    app = FastAPI()
    app.add_middleware(BearerAuthGuard)
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/reload")
    def reload() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/api/integrations/catalog")
    def catalog() -> list[str]:
        return []

    with TestClient(app) as c:
        # Headers are always attached even when auth is disabled.
        monkeypatch.delenv("ATTACKLENS_API_TOKEN", raising=False)
        r = c.get("/api/health")
        assert r.status_code == 200
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert r.headers["referrer-policy"] == "no-referrer"
        assert "default-src 'self'" in r.headers["content-security-policy"]
        assert c.post("/api/reload").status_code == 200
        assert c.get("/api/integrations/catalog").status_code == 200

        # When ATTACKLENS_API_TOKEN is set, mutating routes & /api/integrations/* require it; health stays open.
        monkeypatch.setenv("ATTACKLENS_API_TOKEN", "s3cr3t-token")
        assert c.get("/api/health").status_code == 200
        r_missing = c.post("/api/reload")
        assert r_missing.status_code == 401
        assert r_missing.headers["www-authenticate"] == "Bearer"
        assert r_missing.headers["x-content-type-options"] == "nosniff"
        assert c.post("/api/reload", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert c.post("/api/reload", headers={"Authorization": "Bearer s3cr3t-token"}).status_code == 200
        assert c.get("/api/integrations/catalog").status_code == 401
        assert c.get("/api/integrations/catalog", headers={"Authorization": "Bearer s3cr3t-token"}).status_code == 200


def test_server_info_endpoint_never_leaks_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATTACKLENS_API_TOKEN", "top-secret-value-do-not-expose")
    with TestClient(api.create_app()) as c:
        r = c.get("/api/server/info")
        assert r.status_code == 200
        body = r.json()
        assert body["auth_enabled"] is True
        assert "local_ip" in body and "share_url" in body and "port" in body
        assert "top-secret-value-do-not-expose" not in r.text
