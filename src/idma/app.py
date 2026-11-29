"""IdMA — issue, introspect, revoke short-lived scoped agent tokens."""

from __future__ import annotations

import os
import sqlite3
import threading
import time
import uuid
from typing import Any

import jwt
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

def _required_secret(*names: str) -> str:
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    listed = " or ".join(names)
    raise RuntimeError(f"missing required secret: set {listed}")


SECRET = _required_secret("IDMA_JWT_SECRET", "PAMF_JWT_SECRET")
BOOTSTRAP = _required_secret("IDMA_BOOTSTRAP_TOKEN")
ISSUER = "idma"

# Scopes IdMA is allowed to issue. Anything else is rejected (O-3).
# Override with a comma-separated IDMA_ALLOWED_SCOPES list.
DEFAULT_ALLOWED_SCOPES = (
    "memory:read",
    "memory:write",
    "memory:freeze",
    "memory:forget",
    "identity:issue",
)


def _allowed_scopes() -> frozenset[str]:
    raw = os.environ.get("IDMA_ALLOWED_SCOPES")
    if raw is None:
        return frozenset(DEFAULT_ALLOWED_SCOPES)
    scopes = frozenset(s.strip() for s in raw.split(",") if s.strip())
    if not scopes:
        raise RuntimeError("IDMA_ALLOWED_SCOPES is set but empty")
    return scopes


ALLOWED_SCOPES = _allowed_scopes()

# Revocations are persisted to SQLite so they survive a restart (O-3).
# A store that cannot be opened or written fails closed.
REVOCATION_DB = os.environ.get("IDMA_REVOCATION_DB", "idma_revocations.sqlite3")
_db_lock = threading.Lock()


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(REVOCATION_DB)
    conn.execute("CREATE TABLE IF NOT EXISTS revoked (jti TEXT PRIMARY KEY, revoked_at INTEGER NOT NULL)")
    return conn


def _load_revoked() -> set[str]:
    with _db_lock:
        conn = _db()
        try:
            return {row[0] for row in conn.execute("SELECT jti FROM revoked")}
        finally:
            conn.close()


def _persist_revocation(jti: str) -> None:
    with _db_lock:
        conn = _db()
        try:
            with conn:
                conn.execute(
                    "INSERT OR IGNORE INTO revoked (jti, revoked_at) VALUES (?, ?)",
                    (jti, int(time.time())),
                )
        finally:
            conn.close()


def _is_revoked(jti: Any) -> bool:
    if jti in revoked:
        return True
    try:
        with _db_lock:
            conn = _db()
            try:
                hit = conn.execute("SELECT 1 FROM revoked WHERE jti = ?", (jti,)).fetchone()
            finally:
                conn.close()
    except sqlite3.Error as exc:
        raise HTTPException(503, "revocation store unavailable") from exc
    if hit:
        revoked.add(jti)
        return True
    return False


app = FastAPI(title="IdMA", version="0.1.0")
revoked: set[str] = _load_revoked()
issued: dict[str, dict[str, Any]] = {}


class IssueRequest(BaseModel):
    agent_id: str
    scopes: list[str] = Field(default_factory=lambda: ["memory:read"])
    ttl_seconds: int = 3600


class RevokeRequest(BaseModel):
    jti: str


def _decode(token: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"], issuer=ISSUER)
    except jwt.PyJWTError as exc:
        raise HTTPException(401, f"invalid token: {exc}") from exc
    if _is_revoked(payload.get("jti")):
        raise HTTPException(401, "revoked")
    return payload


def _require_issuer(authorization: str | None, bootstrap: str | None) -> frozenset[str]:
    """Authorize an issuer and return the scopes that caller may grant.

    The bootstrap token may grant any allowed scope. A bearer caller needs the
    identity:issue scope (there is no `sub == "owner"` bypass) and may grant only
    scopes it already holds, so a token can never mint broader access.
    """
    if bootstrap and bootstrap == BOOTSTRAP:
        return ALLOWED_SCOPES
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "bearer or bootstrap required")
    claims = _decode(authorization.removeprefix("Bearer ").strip())
    held = claims.get("scopes", [])
    if not isinstance(held, list) or "identity:issue" not in held:
        raise HTTPException(403, "identity:issue required")
    return ALLOWED_SCOPES & frozenset(s for s in held if isinstance(s, str))


@app.get("/v1/identity/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "issuer": ISSUER, "revoked": len(revoked)}


@app.post("/v1/identity/issue")
def issue(
    body: IssueRequest,
    authorization: str | None = Header(default=None),
    x_bootstrap_token: str | None = Header(default=None),
) -> dict[str, Any]:
    grantable = _require_issuer(authorization, x_bootstrap_token)
    if body.ttl_seconds > 86400:
        raise HTTPException(400, "ttl max 86400")
    unknown = sorted(set(body.scopes) - ALLOWED_SCOPES)
    if unknown:
        raise HTTPException(400, f"scope not allowed: {', '.join(unknown)}")
    beyond = sorted(set(body.scopes) - grantable)
    if beyond:
        raise HTTPException(403, f"caller cannot grant scope: {', '.join(beyond)}")
    jti = uuid.uuid4().hex
    now = int(time.time())
    claims = {
        "sub": body.agent_id,
        "scopes": body.scopes,
        "jti": jti,
        "iss": ISSUER,
        "iat": now,
        "exp": now + body.ttl_seconds,
    }
    token = jwt.encode(claims, SECRET, algorithm="HS256")
    issued[jti] = {"agent_id": body.agent_id, "scopes": body.scopes, "exp": claims["exp"]}
    return {"token": token, "jti": jti, "agent_id": body.agent_id, "scopes": body.scopes, "expires_in": body.ttl_seconds}


@app.post("/v1/identity/introspect")
def introspect(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "bearer required")
    claims = _decode(authorization.removeprefix("Bearer ").strip())
    return {
        "active": True,
        "agent_id": claims["sub"],
        "scopes": claims.get("scopes", []),
        "jti": claims.get("jti"),
        "exp": claims.get("exp"),
    }


@app.post("/v1/identity/revoke")
def revoke(
    body: RevokeRequest,
    authorization: str | None = Header(default=None),
    x_bootstrap_token: str | None = Header(default=None),
) -> dict[str, str]:
    _require_issuer(authorization, x_bootstrap_token)
    try:
        _persist_revocation(body.jti)
    except sqlite3.Error as exc:
        revoked.add(body.jti)
        raise HTTPException(503, "revocation recorded in memory only; persistent store unavailable") from exc
    revoked.add(body.jti)
    return {"status": "revoked", "jti": body.jti}
