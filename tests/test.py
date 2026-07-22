import json
import subprocess
import sys

import httpx
import pytest

sys.path.insert(0, "..")
from server.main import app, sessions, start

PORT = 3456
BASE_URL = f"http://127.0.0.1:{PORT}"
_server = None

CREDENTIALS = {"username": "alice", "password": "secret123"}
BAD_CREDENTIALS = {"username": "hacker", "password": "wrong"}


@pytest.fixture(scope="session", autouse=True)
def run_server():
    global _server
    _server = start(PORT)
    yield
    _server.should_exit = True


# ---------------------------------------------------------------------------
# Group 1 — Server health
# ---------------------------------------------------------------------------

def test_health_returns_200():
    r = httpx.get(f"{BASE_URL}/health")
    assert r.status_code == 200


def test_health_body():
    r = httpx.get(f"{BASE_URL}/health")
    assert r.json()["status"] == "ok"


def test_session_endpoint_sets_cookie():
    r = httpx.get(f"{BASE_URL}/session")
    assert r.status_code == 200
    assert "session_id" in r.cookies


def test_session_endpoint_returns_session_id_in_body():
    r = httpx.get(f"{BASE_URL}/session")
    assert "session_id" in r.json()


def test_existing_session_cookie_reused():
    r1 = httpx.get(f"{BASE_URL}/session")
    sid = r1.cookies["session_id"]
    r2 = httpx.get(f"{BASE_URL}/session", cookies={"session_id": sid})
    assert r2.json()["session_id"] == sid


# ---------------------------------------------------------------------------
# Group 2 — True positives: tool detects SESSION_FIXATION on vulnerable endpoint
# ---------------------------------------------------------------------------

def test_vulnerable_endpoint_does_not_regenerate_session():
    with httpx.Client(base_url=BASE_URL) as client:
        client.get("/session")
        pre = client.cookies.get("session_id")
        assert pre is not None

        r = client.post("/login/vulnerable", json=CREDENTIALS)
        assert r.status_code == 200

        post = client.cookies.get("session_id")
        assert pre == post, "Vulnerable endpoint must not change the session ID"


def test_tool_detects_session_fixation():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert any(f["vulnerability_type"] == "SESSION_FIXATION" for f in data["findings"])


def test_tool_flags_vulnerable_endpoint():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    endpoints = [f["endpoint"] for f in data["findings"]]
    assert "/login/vulnerable" in endpoints


def test_vulnerable_finding_severity_is_high():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    for f in data["findings"]:
        if f["endpoint"] == "/login/vulnerable":
            assert f["severity"] == "HIGH"
            return
    pytest.fail("No finding for /login/vulnerable")


def test_attacker_planted_session_works_after_victim_login():
    """Core session fixation proof: attacker plants a session ID, victim logs in, attacker gets access."""
    with httpx.Client(base_url=BASE_URL) as attacker:
        # Attacker obtains a valid (unauthenticated) session ID
        attacker.get("/session")
        attacker_sid = attacker.cookies["session_id"]

    # Victim logs in using the attacker's session ID (planted via a crafted link)
    r = httpx.post(
        f"{BASE_URL}/login/vulnerable",
        json=CREDENTIALS,
        cookies={"session_id": attacker_sid},
    )
    assert r.status_code == 200

    # Attacker reuses the same session ID and is now authenticated
    r2 = httpx.get(f"{BASE_URL}/profile", cookies={"session_id": attacker_sid})
    assert r2.status_code == 200
    assert r2.json()["authenticated"] is True


# ---------------------------------------------------------------------------
# Group 3 — False positives: safe endpoint should NOT be flagged
# ---------------------------------------------------------------------------

def test_safe_endpoint_regenerates_session():
    with httpx.Client(base_url=BASE_URL) as client:
        client.get("/session")
        pre = client.cookies.get("session_id")
        assert pre is not None

        r = client.post("/login/safe", json=CREDENTIALS)
        assert r.status_code == 200

        post = client.cookies.get("session_id")
        assert post is not None, "Safe endpoint must set a new session cookie"
        assert pre != post, "Safe endpoint must issue a different session ID"


def test_tool_does_not_flag_safe_endpoint():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    safe_findings = [f for f in data["findings"] if f["endpoint"] == "/login/safe"]
    assert len(safe_findings) == 0


def test_old_session_invalidated_after_safe_login():
    with httpx.Client(base_url=BASE_URL) as client:
        client.get("/session")
        old_sid = client.cookies["session_id"]

        client.post("/login/safe", json=CREDENTIALS)

    # Old session should be gone from the server store
    r = httpx.get(f"{BASE_URL}/profile", cookies={"session_id": old_sid})
    assert r.status_code == 401


def test_safe_planted_session_does_not_work():
    """Session fixation attack fails against the safe endpoint."""
    with httpx.Client(base_url=BASE_URL) as attacker:
        attacker.get("/session")
        attacker_sid = attacker.cookies["session_id"]

    # Victim logs in via safe endpoint while carrying attacker's session
    httpx.post(
        f"{BASE_URL}/login/safe",
        json=CREDENTIALS,
        cookies={"session_id": attacker_sid},
    )

    # Attacker reuses the planted session — must be rejected
    r = httpx.get(f"{BASE_URL}/profile", cookies={"session_id": attacker_sid})
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# Group 4 — Output format validation
# ---------------------------------------------------------------------------

def test_output_is_valid_json():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    assert isinstance(data, dict)


def test_output_has_target_field():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    assert "target" in data
    assert data["target"] == BASE_URL


def test_output_has_findings_list():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    assert "findings" in data
    assert isinstance(data["findings"], list)


def test_output_has_summary():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    assert "summary" in data
    assert isinstance(data["summary"], str)
    assert len(data["summary"]) > 0


def test_finding_has_all_required_fields():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    for finding in data["findings"]:
        assert "endpoint" in finding
        assert "vulnerability_type" in finding
        assert "evidence" in finding
        assert "severity" in finding


# ---------------------------------------------------------------------------
# Group 5 — Edge cases
# ---------------------------------------------------------------------------

def test_unreachable_server_returns_empty_findings():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", "http://127.0.0.1:19998"],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["findings"] == []


def test_unreachable_server_output_is_valid_json():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", "http://127.0.0.1:19997"],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    assert "target" in data
    assert "findings" in data
    assert "summary" in data


def test_invalid_credentials_rejected_by_vulnerable_endpoint():
    r = httpx.post(f"{BASE_URL}/login/vulnerable", json=BAD_CREDENTIALS)
    assert r.status_code == 401


def test_invalid_credentials_rejected_by_safe_endpoint():
    r = httpx.post(f"{BASE_URL}/login/safe", json=BAD_CREDENTIALS)
    assert r.status_code == 401


def test_profile_without_session_returns_401():
    r = httpx.get(f"{BASE_URL}/profile")
    assert r.status_code == 401


def test_profile_with_unknown_session_returns_401():
    r = httpx.get(f"{BASE_URL}/profile", cookies={"session_id": "00000000-0000-0000-0000-000000000000"})
    assert r.status_code == 401
