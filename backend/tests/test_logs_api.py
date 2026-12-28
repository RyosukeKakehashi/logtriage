"""Integration tests for the LogTriage REST API endpoints."""

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.log import TriageResult
from app.schemas.triage import Severity


async def test_health_endpoint(client: AsyncClient) -> None:
    """GET /health should return status ok."""
    response = await client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


async def test_ingest_single_log(client: AsyncClient) -> None:
    """POST /api/v1/logs should accept a single raw log string and persist parsed fields."""
    raw_log = (
        "Dec 26 09:10:01 bastion-01 sshd[10412]: "
        "Failed password for invalid user admin from 203.0.113.42 port 54321 ssh2"
    )
    response = await client.post("/api/v1/logs", json={"logs": raw_log})

    assert response.status_code == 201
    data = response.json()
    assert len(data) == 1
    record = data[0]
    assert record["id"] == 1
    assert record["source_type"] == "sshd"
    assert record["raw_log"] == raw_log
    assert record["src_ip"] == "203.0.113.42"
    assert record["dest_port"] == 22
    assert record["event_action"] == "failed_password"
    assert record["log_timestamp"] is not None
    assert record["ingested_at"] is not None


async def test_ingest_batch_logs(client: AsyncClient) -> None:
    """POST /api/v1/logs should accept an array of mixed log formats."""
    payload = {
        "logs": [
            (
                "Dec 26 09:12:30 bastion-01 sshd[10455]: "
                "Accepted publickey for deploy from 192.0.2.15 port 51234 ssh2"
            ),
            (
                "Dec 26 09:20:01 fw-01 kernel: [nft-drop] "
                "IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 PROTO=TCP SPT=49821 DPT=445 SYN"
            ),
            "Unrecognized plain log message",
        ]
    }
    response = await client.post("/api/v1/logs", json=payload)

    assert response.status_code == 201
    data = response.json()
    assert len(data) == 3

    assert data[0]["source_type"] == "sshd"
    assert data[0]["event_action"] == "accepted_publickey"
    assert data[0]["src_ip"] == "192.0.2.15"

    assert data[1]["source_type"] == "nftables"
    assert data[1]["event_action"] == "dropped"
    assert data[1]["src_ip"] == "203.0.113.55"
    assert data[1]["dest_port"] == 445

    assert data[2]["source_type"] == "unknown"
    assert data[2]["event_action"] == "unknown"
    assert data[2]["src_ip"] is None
    assert data[2]["dest_port"] is None


async def test_ingest_rejects_empty_payloads(client: AsyncClient) -> None:
    """POST /api/v1/logs should reject blank strings or empty lists with 422."""
    for invalid_payload in ({"logs": ""}, {"logs": "   "}, {"logs": []}, {"logs": ["valid", "  "]}):
        response = await client.post("/api/v1/logs", json=invalid_payload)
        assert response.status_code == 422


async def test_list_logs_filtering_and_pagination(client: AsyncClient) -> None:
    """GET /api/v1/logs should support src_ip, source_type, limit, and offset."""
    logs = [
        "Dec 26 09:10:01 h1 sshd[1]: Failed password for root from 203.0.113.42 port 50001 ssh2",
        "Dec 26 09:10:02 h1 sshd[2]: Failed password for root from 203.0.113.42 port 50002 ssh2",
        (
            "Dec 26 09:20:01 h1 kernel: [nft-drop] "
            "IN=eth0 OUT= SRC=203.0.113.42 DST=10.0.0.5 PROTO=TCP DPT=22"
        ),
        (
            "Dec 26 09:20:02 h1 kernel: [nft-drop] "
            "IN=eth0 OUT= SRC=198.51.100.9 DST=10.0.0.5 PROTO=TCP DPT=3389"
        ),
    ]
    ingest_res = await client.post("/api/v1/logs", json={"logs": logs})
    assert ingest_res.status_code == 201

    # Full list with defaults
    all_res = await client.get("/api/v1/logs")
    assert all_res.status_code == 200
    body = all_res.json()
    assert body["total"] == 4
    assert body["limit"] == 50
    assert body["offset"] == 0
    assert len(body["items"]) == 4

    # Filter by src_ip
    ip_res = await client.get("/api/v1/logs", params={"src_ip": "203.0.113.42"})
    assert ip_res.status_code == 200
    assert ip_res.json()["total"] == 3
    assert all(item["src_ip"] == "203.0.113.42" for item in ip_res.json()["items"])

    # Filter by source_type
    nft_res = await client.get("/api/v1/logs", params={"source_type": "nftables"})
    assert nft_res.status_code == 200
    assert nft_res.json()["total"] == 2
    assert all(item["source_type"] == "nftables" for item in nft_res.json()["items"])

    # Combined filters
    combo_res = await client.get(
        "/api/v1/logs",
        params={"src_ip": "203.0.113.42", "source_type": "sshd"},
    )
    assert combo_res.status_code == 200
    assert combo_res.json()["total"] == 2

    # Pagination
    page_res = await client.get("/api/v1/logs", params={"limit": 2, "offset": 1})
    assert page_res.status_code == 200
    page_body = page_res.json()
    assert page_body["total"] == 4
    assert page_body["limit"] == 2
    assert page_body["offset"] == 1
    assert len(page_body["items"]) == 2


async def test_get_log_detail_without_and_with_triage_result(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    """GET /api/v1/logs/{id} should return nested triage_result when present."""
    ingest_res = await client.post(
        "/api/v1/logs",
        json={
            "logs": (
                "Dec 26 09:20:01 fw-01 kernel: [nft-drop] "
                "IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 PROTO=TCP SPT=49821 DPT=3389 SYN"
            )
        },
    )
    assert ingest_res.status_code == 201
    log_id: int = ingest_res.json()[0]["id"]

    # Before triage
    detail_before = await client.get(f"/api/v1/logs/{log_id}")
    assert detail_before.status_code == 200
    assert detail_before.json()["id"] == log_id
    assert detail_before.json()["triage_result"] is None

    # Insert a TriageResult directly to verify relational eager loading for Day 2
    triage = TriageResult(
        log_event_id=log_id,
        severity=Severity.HIGH.value,
        attack_type="rdp_port_scan",
        summary="Dropped TCP SYN probe targeting RDP port 3389.",
        recommended_action="nft add rule inet filter input ip saddr 203.0.113.55 drop",
        confidence_score=0.88,
    )
    db_session.add(triage)
    await db_session.commit()

    # After triage
    detail_after = await client.get(f"/api/v1/logs/{log_id}")
    assert detail_after.status_code == 200
    detail_body = detail_after.json()
    assert detail_body["triage_result"] is not None
    assert detail_body["triage_result"]["log_event_id"] == log_id
    assert detail_body["triage_result"]["severity"] == "HIGH"
    assert detail_body["triage_result"]["attack_type"] == "rdp_port_scan"
    assert detail_body["triage_result"]["confidence_score"] == 0.88


async def test_get_log_detail_not_found(client: AsyncClient) -> None:
    """GET /api/v1/logs/{id} should return 404 when the log event does not exist."""
    response = await client.get("/api/v1/logs/99999")

    assert response.status_code == 404
    assert "99999" in response.json()["detail"]


async def test_cors_headers_for_frontend_origins(client: AsyncClient) -> None:
    """CORSMiddleware should allow requests from local Vite and Docker frontend origins."""
    for origin in ("http://localhost:5173", "http://localhost:3000"):
        response = await client.options(
            "/api/v1/logs",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == origin


def test_cors_origins_setting_accepts_csv_and_json() -> None:
    """Settings.cors_origins should parse both comma-separated strings and JSON arrays."""
    csv_settings = Settings(cors_origins="http://localhost:3000, http://localhost:5173")
    json_settings = Settings(cors_origins='["http://localhost:3000","http://localhost:5173"]')

    assert csv_settings.cors_origins == ["http://localhost:3000", "http://localhost:5173"]
    assert json_settings.cors_origins == ["http://localhost:3000", "http://localhost:5173"]

