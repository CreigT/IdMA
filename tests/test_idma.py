import os
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ["IDMA_JWT_SECRET"] = "test-secret"
os.environ["IDMA_BOOTSTRAP_TOKEN"] = "boot"
os.environ.setdefault(
    "IDMA_REVOCATION_DB",
    os.path.join(tempfile.mkdtemp(prefix="idma-test-"), "revocations.sqlite3"),
)

from fastapi.testclient import TestClient

from src.idma.app import app, revoked

client = TestClient(app)


def setup_function() -> None:
    revoked.clear()


def test_health() -> None:
    assert client.get("/v1/identity/health").json()["status"] == "ok"


def test_issue_introspect_revoke() -> None:
    r = client.post(
        "/v1/identity/issue",
        json={"agent_id": "refund_agent", "scopes": ["memory:write", "memory:read"], "ttl_seconds": 60},
        headers={"X-Bootstrap-Token": "boot"},
    )
    assert r.status_code == 200
    token = r.json()["token"]
    jti = r.json()["jti"]
    i = client.post("/v1/identity/introspect", headers={"Authorization": f"Bearer {token}"})
    assert i.status_code == 200
    assert i.json()["agent_id"] == "refund_agent"
    client.post("/v1/identity/revoke", json={"jti": jti}, headers={"X-Bootstrap-Token": "boot"})
    dead = client.post("/v1/identity/introspect", headers={"Authorization": f"Bearer {token}"})
    assert dead.status_code == 401


def test_issue_without_auth() -> None:
    r = client.post("/v1/identity/issue", json={"agent_id": "x"})
    assert r.status_code == 401


def _import_app_in_subprocess(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    merged = {k: v for k, v in os.environ.items() if k not in {"IDMA_JWT_SECRET", "PAMF_JWT_SECRET", "IDMA_BOOTSTRAP_TOKEN"}}
    merged.update(env)
    merged["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    return subprocess.run(
        [sys.executable, "-c", "from src.idma.app import app"],
        cwd=merged["PYTHONPATH"],
        env=merged,
        capture_output=True,
        text=True,
        check=False,
    )


def test_startup_fails_without_secrets() -> None:
    result = _import_app_in_subprocess({})
    assert result.returncode != 0
    assert "missing required secret" in result.stderr


def test_startup_fails_without_jwt_secret() -> None:
    result = _import_app_in_subprocess({"IDMA_BOOTSTRAP_TOKEN": "boot"})
    assert result.returncode != 0
    assert "IDMA_JWT_SECRET" in result.stderr


def test_startup_fails_without_bootstrap_token() -> None:
    result = _import_app_in_subprocess({"IDMA_JWT_SECRET": "test-secret"})
    assert result.returncode != 0
    assert "IDMA_BOOTSTRAP_TOKEN" in result.stderr


def test_startup_succeeds_with_explicit_secrets() -> None:
    result = _import_app_in_subprocess({"IDMA_JWT_SECRET": "test-secret", "IDMA_BOOTSTRAP_TOKEN": "boot"})
    assert result.returncode == 0, result.stderr
