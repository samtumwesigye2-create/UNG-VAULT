from dataclasses import dataclass
import json
from urllib import request, error
from fastapi import Header, HTTPException
from .config import load_settings

CLEARANCE = {"public":0,"internal":1,"confidential":2,"restricted":3,"top_secret":4}
ROLE_CLEARANCE = {
    "platform-admin": "top_secret",
    "security-admin": "restricted",
    "corporate-user": "confidential",
    "service": "restricted",
    "vendor": "internal",
    "contractor": "internal",
}

@dataclass(frozen=True)
class Principal:
    subject: str
    clearance: str
    compartments: frozenset[str]
    claims: dict


def _introspect(authorization: str) -> dict:
    s = load_settings()
    req = request.Request(
        s.janus_introspect_url,
        method="POST",
        headers={"Authorization": authorization, "Accept": "application/json"},
    )
    try:
        with request.urlopen(req, timeout=s.janus_timeout_seconds) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except error.HTTPError as e:
        if e.code in (401, 403):
            raise HTTPException(401, "Invalid or expired JANUS token") from e
        raise HTTPException(503, "JANUS authorization service unavailable") from e
    except Exception as e:
        raise HTTPException(503, "JANUS authorization service unavailable") from e
    if not body.get("active") or not isinstance(body.get("principal"), dict):
        raise HTTPException(401, "Invalid or expired JANUS token")
    return body["principal"]


def exchange_scif_handle(authorization: str) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Missing JANUS bearer token")
    s = load_settings()
    base = s.janus_introspect_url.rsplit("/v1/auth/introspect", 1)[0]
    req = request.Request(
        base + "/v1/auth/scif-handle",
        method="POST",
        data=b"",
        headers={"Authorization": authorization, "Accept": "application/json"},
    )
    try:
        with request.urlopen(req, timeout=s.janus_timeout_seconds) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except error.HTTPError as e:
        if e.code in (400, 401, 403):
            raise HTTPException(e.code, "JANUS SCIF authorization exchange denied") from e
        raise HTTPException(503, "JANUS authorization service unavailable") from e
    except Exception as e:
        raise HTTPException(503, "JANUS authorization service unavailable") from e
    token = body.get("access_token")
    if not isinstance(token, str) or not token.startswith("scif_"):
        raise HTTPException(503, "JANUS returned an invalid SCIF authorization handle")
    return "Bearer " + token


def principal_from_authorization(authorization: str) -> Principal:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Missing JANUS bearer token")
    claims = _introspect(authorization)
    permissions = set(map(str, claims.get("permissions", [])))

    # Clearance is an explicit JANUS grant, never inferred from a broad role.
    # Accept either the canonical clearance claim or a matching permission.
    clearance = str(claims.get("clearance") or "").strip().lower()
    granted_clearances = {
        item.split(":", 2)[2].lower()
        for item in permissions
        if item.startswith("vault:clearance:") and item.count(":") == 2
    }
    if not clearance:
        clearance = max(granted_clearances, key=lambda level: CLEARANCE.get(level, -1), default="public")
    if clearance not in CLEARANCE:
        raise HTTPException(403, "JANUS principal has an invalid clearance grant")
    if clearance != "public" and clearance not in granted_clearances and claims.get("clearance") is None:
        raise HTTPException(403, "JANUS clearance must be explicitly granted")

    compartments = {
        p.split(":", 2)[2]
        for p in permissions
        if p.startswith("vault:compartment:") and p.count(":") >= 2
    }
    if "vault:compartment:*" in permissions:
        compartments.add("*")

    subject = str(claims.get("id") or claims.get("sub") or "").strip()
    if not subject:
        raise HTTPException(401, "JANUS principal has no stable subject")
    return Principal(subject, clearance, frozenset(compartments), claims)


def require_principal(authorization: str = Header(None)) -> Principal:
    return principal_from_authorization(authorization)


def authorize(p: Principal, classification: str, compartment: str) -> None:
    if classification not in CLEARANCE:
        raise HTTPException(400, "Invalid classification")
    if CLEARANCE[p.clearance] < CLEARANCE[classification]:
        raise HTTPException(403, "Insufficient clearance")
    if "*" not in p.compartments and compartment not in p.compartments:
        raise HTTPException(403, "Compartment access denied")
