import importlib
import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient

# Must be at least MIN_API_KEY_LENGTH (16) characters or the module
# refuses to import.
TEST_API_KEY = "test-api-key-0123456789"


def _create_test_client(tmp_path):
    db_path = Path(tmp_path) / "signals.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)

    os.environ["SANTAMON_DB_PATH"] = str(db_path)
    os.environ["SANTAMON_API_KEY"] = TEST_API_KEY

    # Ensure a fresh module load with the new environment variables
    sys.modules.pop("backend.backend", None)
    backend_module = importlib.import_module("backend.backend")

    return backend_module


SIGNAL_PAYLOAD = {
    "signal_id": "signal-auth-1",
    "ts": "2024-01-01T00:00:00Z",
    "host_id": "host-1",
    "rule_id": "rule-1",
    "severity": "critical",
    "title": "Credential theft detected",
    "tags": ["T1555"],
    "context": {"actor_path": "/tmp/evil"},
}


def test_endpoints_reject_missing_api_key(tmp_path):
    """Every data endpoint must require the API key."""
    backend_module = _create_test_client(tmp_path)

    with TestClient(backend_module.app) as client:
        requests = [
            ("post", "/ingest", {"json": SIGNAL_PAYLOAD}),
            ("post", "/agents/heartbeat", {"json": {
                "agent_id": "host-1",
                "timestamp": "2024-01-01T00:00:00Z",
                "version": "0.1.0",
                "os_version": "15.2",
            }}),
            ("get", "/signals", {}),
            ("get", "/stats", {}),
            ("get", "/agents", {}),
            ("patch", "/signals/signal-auth-1/status", {"json": {"status": "resolved"}}),
        ]

        for method, path, kwargs in requests:
            response = getattr(client, method)(path, **kwargs)
            assert response.status_code == 401, (
                f"{method.upper()} {path} returned {response.status_code}, expected 401"
            )


def test_endpoints_reject_wrong_api_key(tmp_path):
    backend_module = _create_test_client(tmp_path)
    headers = {"X-API-Key": "not-the-right-key"}

    with TestClient(backend_module.app) as client:
        assert client.get("/signals", headers=headers).status_code == 401
        assert client.get("/stats", headers=headers).status_code == 401
        assert client.get("/agents", headers=headers).status_code == 401
        assert client.post("/ingest", json=SIGNAL_PAYLOAD, headers=headers).status_code == 401


def test_signal_cannot_be_resolved_without_api_key(tmp_path):
    """
    An unauthenticated PATCH must not be able to clear a signal out of the
    console's default (status=open) view.
    """
    backend_module = _create_test_client(tmp_path)
    headers = {"X-API-Key": TEST_API_KEY}

    with TestClient(backend_module.app) as client:
        assert client.post("/ingest", json=SIGNAL_PAYLOAD, headers=headers).status_code == 200

        # Unauthenticated attempt to silence the alert
        assert client.patch(
            "/signals/signal-auth-1/status", json={"status": "resolved"}
        ).status_code == 401

        # The signal is still visible to an authenticated operator
        open_signals = client.get("/signals?status=open", headers=headers).json()
        assert open_signals["count"] == 1
        assert open_signals["signals"][0]["signal_id"] == "signal-auth-1"


def test_authenticated_requests_succeed(tmp_path):
    backend_module = _create_test_client(tmp_path)
    headers = {"X-API-Key": TEST_API_KEY}

    with TestClient(backend_module.app) as client:
        assert client.post("/ingest", json=SIGNAL_PAYLOAD, headers=headers).status_code == 200
        assert client.get("/signals", headers=headers).status_code == 200
        assert client.get("/stats", headers=headers).status_code == 200
        assert client.get("/agents", headers=headers).status_code == 200
        assert client.patch(
            "/signals/signal-auth-1/status", json={"status": "resolved"}, headers=headers
        ).status_code == 200


def test_health_remains_public(tmp_path):
    """/health is intentionally unauthenticated so monitoring can poll it."""
    backend_module = _create_test_client(tmp_path)

    with TestClient(backend_module.app) as client:
        assert client.get("/health").status_code == 200


def test_ingest_duplicate_flag(tmp_path):
    backend_module = _create_test_client(tmp_path)

    payload = {
        "signal_id": "signal-123",
        "ts": "2024-01-01T00:00:00Z",
        "host_id": "host-1",
        "rule_id": "rule-1",
        "severity": "low",
        "title": "Test signal",
        "tags": ["foo", "bar"],
        "context": {"example": True},
    }

    headers = {"X-API-Key": TEST_API_KEY}

    with TestClient(backend_module.app) as client:
        first_response = client.post("/ingest", json=payload, headers=headers)
        assert first_response.status_code == 200
        assert first_response.json()["duplicate"] is False

        second_response = client.post("/ingest", json=payload, headers=headers)
        assert second_response.status_code == 200
        assert second_response.json()["duplicate"] is True
