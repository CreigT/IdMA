"""O-3: scope allow-list, no `sub == "owner"` bypass, persisted revocations."""

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("IDMA_JWT_SECRET", "test-secret")
os.environ.setdefault("IDMA_BOOTSTRAP_TOKEN", "boot")
os.environ.setdefault(
    "IDMA_REVOCATION_DB",
    os.path.join(tempfile.mkdtemp(prefix="idma-test-"), "revocations.sqlite3"),
)

import jwt
from fastapi.testclient import TestClient

from src.idma.app import ALLOWED_SCOPES, SECRET, app

client = TestClient(app)
BOOT = {"X-Bootstrap-Token": "boot"}
ROOT = Path(__file__).resolve().parents[1]


def _issue(scopes, headers=BOOT, agent_id="a"):
    return client.post(
        "/v1/identity/issue",
        json={"agent_id": agent_id, "scopes": scopes, "ttl_seconds": 60},
        headers=headers,
    )


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_unknown_scope_rejected() -> None:
    r = _issue(["memory:read", "admin:everything"])
    assert r.status_code == 400
    assert "admin:everything" in r.json()["detail"]


def test_default_allow_list() -> None:
    assert ALLOWED_SCOPES == {
        "memory:read", "memory:write", "memory:freeze", "memory:forget", "identity:issue",
    }


def test_owner_sub_without_issue_scope_cannot_issue() -> None:
    now = int(time.time())
    forged = jwt.encode(
        {"sub": "owner", "scopes": ["memory:read"], "jti": "x1", "iss": "idma", "iat": now, "exp": now + 60},
        SECRET,
        algorithm="HS256",
    )
    r = _issue(["memory:read"], headers=_bearer(forged))
    assert r.status_code == 403


def test_owner_token_issued_via_api_cannot_issue() -> None:
    token = _issue(["memory:read"], agent_id="owner").json()["token"]
    assert _issue(["memory:read"], headers=_bearer(token)).status_code == 403


def test_bearer_issuer_limited_to_its_own_scopes() -> None:
    issuer = _issue(["identity:issue", "memory:read"], agent_id="issuer").json()["token"]
    ok = _issue(["memory:read"], headers=_bearer(issuer))
    assert ok.status_code == 200
    escalate = _issue(["memory:write"], headers=_bearer(issuer))
    assert escalate.status_code == 403
    assert "memory:write" in escalate.json()["detail"]


def test_bootstrap_can_grant_any_allowed_scope() -> None:
    assert _issue(sorted(ALLOWED_SCOPES)).status_code == 200


def _run(code: str, db: str, extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.update({"IDMA_JWT_SECRET": "test-secret", "IDMA_BOOTSTRAP_TOKEN": "boot", "IDMA_REVOCATION_DB": db})
    env.update(extra or {})
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=env, capture_output=True, text=True, check=False)


def test_revocation_survives_restart(tmp_path: Path) -> None:
    db = str(tmp_path / "rev.sqlite3")
    first = _run(
        "from fastapi.testclient import TestClient\n"
        "from src.idma.app import app\n"
        "c = TestClient(app)\n"
        "r = c.post('/v1/identity/issue', json={'agent_id': 'a', 'scopes': ['memory:read']}, headers={'X-Bootstrap-Token': 'boot'})\n"
        "tok = r.json()['token']\n"
        "assert c.post('/v1/identity/revoke', json={'jti': r.json()['jti']}, headers={'X-Bootstrap-Token': 'boot'}).status_code == 200\n"
        "print(tok)\n",
        db,
    )
    assert first.returncode == 0, first.stderr
    token = first.stdout.strip().splitlines()[-1]
    second = subprocess.run(
        [sys.executable, "-c",
         "import sys\n"
         "from fastapi.testclient import TestClient\n"
         "from src.idma.app import app\n"
         "c = TestClient(app)\n"
         "print(c.post('/v1/identity/introspect', headers={'Authorization': 'Bearer ' + sys.argv[1]}).status_code)\n",
         token],
        cwd=str(ROOT),
        env={**os.environ, "IDMA_JWT_SECRET": "test-secret", "IDMA_BOOTSTRAP_TOKEN": "boot", "IDMA_REVOCATION_DB": db, "PYTHONPATH": str(ROOT)},
        capture_output=True, text=True, check=False,
    )
    assert second.returncode == 0, second.stderr
    assert second.stdout.strip().splitlines()[-1] == "401"


def test_allowed_scopes_env_override(tmp_path: Path) -> None:
    db = str(tmp_path / "rev.sqlite3")
    result = _run(
        "from src.idma.app import ALLOWED_SCOPES\nprint(sorted(ALLOWED_SCOPES))\n",
        db,
        {"IDMA_ALLOWED_SCOPES": "memory:read, identity:issue"},
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "['identity:issue', 'memory:read']"


def test_empty_allowed_scopes_refuses_to_start(tmp_path: Path) -> None:
    result = _run("from src.idma.app import app\n", str(tmp_path / "rev.sqlite3"), {"IDMA_ALLOWED_SCOPES": " , "})
    assert result.returncode != 0
    assert "IDMA_ALLOWED_SCOPES" in result.stderr
