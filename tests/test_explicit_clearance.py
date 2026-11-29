import pytest
from fastapi import HTTPException

from app.auth import principal_from_authorization


def test_broad_admin_role_does_not_grant_clearance(monkeypatch):
    monkeypatch.setattr("app.auth._introspect", lambda token: {
        "id": "admin-1",
        "roles": ["platform-admin"],
        "permissions": [],
    })
    principal = principal_from_authorization("Bearer test-token")
    assert principal.clearance == "public"
    assert principal.compartments == frozenset()


def test_explicit_clearance_and_compartment_grants_are_honored(monkeypatch):
    monkeypatch.setattr("app.auth._introspect", lambda token: {
        "id": "reviewer-1",
        "clearance": "restricted",
        "permissions": ["vault:compartment:military"],
    })
    principal = principal_from_authorization("Bearer test-token")
    assert principal.clearance == "restricted"
    assert "military" in principal.compartments


def test_invalid_clearance_fails_closed(monkeypatch):
    monkeypatch.setattr("app.auth._introspect", lambda token: {
        "id": "user-1",
        "clearance": "unlimited",
        "permissions": [],
    })
    with pytest.raises(HTTPException) as exc:
        principal_from_authorization("Bearer test-token")
    assert exc.value.status_code == 403


def test_missing_stable_subject_fails_closed(monkeypatch):
    monkeypatch.setattr("app.auth._introspect", lambda token: {
        "roles": ["platform-admin"],
        "permissions": [],
    })
    with pytest.raises(HTTPException) as exc:
        principal_from_authorization("Bearer test-token")
    assert exc.value.status_code == 401
