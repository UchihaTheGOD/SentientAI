"""block_ip()/unblock_ip() post to the website's temp-block API.

No live backend: the session's post is stubbed, as in the scan-report
client tests. Blocking is admin-only and explicit — and only public
IPs may be blocked, so the operator can never lock themselves out of
their own machine or lab.
"""

import json

import pytest
import requests

from ..client import (AuthError, BackendClient, BackendError,
                      ValidationError, validate_block_ip)


def _response(status, payload=None, raw=None):
    resp = requests.Response()
    resp.status_code = status
    if payload is not None:
        resp._content = json.dumps(payload).encode()
        resp.headers["Content-Type"] = "application/json"
    else:
        resp._content = (raw or "").encode()
    return resp


def _authed_client():
    client = BackendClient("http://127.0.0.1:1")
    client._authed = True
    client.session.cookies.set("csrf_token", "test-csrf")
    return client


def test_validate_block_ip_accepts_public():
    assert validate_block_ip("8.8.8.8") == "8.8.8.8"
    assert validate_block_ip(" 2606:4700:4700::1111 ") == (
        "2606:4700:4700::1111")


@pytest.mark.parametrize("bad", [
    "not-an-ip", "", "999.1.1.1", "example.com",
    "127.0.0.1", "::1", "10.0.0.5", "192.168.1.1", "172.16.0.9",
    "169.254.1.1", "0.0.0.0", "224.0.0.1", "fe80::1",
])
def test_validate_block_ip_refuses(bad):
    with pytest.raises(ValidationError):
        validate_block_ip(bad)


def test_block_ip_posts_payload(monkeypatch):
    client = _authed_client()
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen["payload"] = kwargs.get("json")
        seen["headers"] = kwargs.get("headers")
        return _response(200, {"id": 5, "kind": "ip", "value": "8.8.8.8",
                               "expires_at": "2026-12-01T20:30:00+00:00",
                               "active": True})

    monkeypatch.setattr(client.session, "post", fake_post)
    result = client.block_ip(
        "8.8.8.8", 30, "blocked from Security Lab scanner")
    assert result["id"] == 5
    assert seen["url"] == "http://127.0.0.1:1/api/sentinel/blocks"
    assert seen["payload"] == {
        "kind": "ip", "value": "8.8.8.8", "ttl_minutes": 30,
        "reason": "blocked from Security Lab scanner"}
    assert seen["headers"]["X-CSRF-Token"] == "test-csrf"


def test_block_ip_rejects_bad_ip_without_posting(monkeypatch):
    client = _authed_client()
    called = []
    monkeypatch.setattr(client.session, "post",
                        lambda *a, **k: called.append(True))
    with pytest.raises(ValidationError):
        client.block_ip("192.168.1.1")
    with pytest.raises(ValidationError):
        client.block_ip("not-an-ip")
    assert called == []


def test_block_ip_clamps_ttl(monkeypatch):
    client = _authed_client()
    seen = {}

    def fake_post(url, **kwargs):
        seen["payload"] = kwargs.get("json")
        return _response(200, {"id": 6, "kind": "ip", "value": "8.8.8.8",
                               "active": True})

    monkeypatch.setattr(client.session, "post", fake_post)
    client.block_ip("8.8.8.8", 0)
    assert seen["payload"]["ttl_minutes"] == 1
    client.block_ip("8.8.8.8", 99999)
    assert seen["payload"]["ttl_minutes"] == 1440


def test_block_ip_requires_auth(monkeypatch):
    client = BackendClient("http://127.0.0.1:1")
    called = []
    monkeypatch.setattr(client.session, "post",
                        lambda *a, **k: called.append(True))
    with pytest.raises(AuthError):
        client.block_ip("8.8.8.8")
    assert called == []


def test_block_ip_surfaces_backend_400(monkeypatch):
    client = _authed_client()

    def fake_post(url, **kwargs):
        return _response(400, {"detail": "allowlisted IP cannot be blocked"})

    monkeypatch.setattr(client.session, "post", fake_post)
    with pytest.raises(BackendError, match="allowlisted"):
        client.block_ip("8.8.8.8")


def test_unblock_ip_posts_revoke(monkeypatch):
    client = _authed_client()
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen["payload"] = kwargs.get("json")
        return _response(200, {"id": 5, "active": False})

    monkeypatch.setattr(client.session, "post", fake_post)
    result = client.unblock_ip(5)
    assert result["active"] is False
    assert seen["url"] == "http://127.0.0.1:1/api/sentinel/blocks/5/revoke"
    assert seen["payload"] == {}
