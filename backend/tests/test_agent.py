"""Unit and API integration tests for the Gemini AI triage agent."""

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from google.genai import errors as genai_errors
from google.genai import types
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.log import LogEvent, TriageResult
from app.schemas.triage import Severity, TriageOutput
from app.services.agent import (
    SYSTEM_INSTRUCTION,
    get_recent_logs_by_ip,
    triage_log_event,
)


def _make_function_call_response(
    *,
    name: str,
    args: dict[str, Any],
    call_id: str | None = "call-1",
) -> types.GenerateContentResponse:
    """Build a Gemini response requesting a single function call."""
    part = types.Part(function_call=types.FunctionCall(id=call_id, name=name, args=args))
    return types.GenerateContentResponse(
        candidates=[
            types.Candidate(content=types.Content(role="model", parts=[part])),
        ]
    )


def _make_structured_response(output: TriageOutput) -> types.GenerateContentResponse:
    """Build a Gemini response returning a JSON-serialized TriageOutput."""
    part = types.Part.from_text(text=output.model_dump_json())
    return types.GenerateContentResponse(
        candidates=[
            types.Candidate(content=types.Content(role="model", parts=[part])),
        ]
    )


def _build_mock_genai_client(
    responses: list[types.GenerateContentResponse] | Exception,
) -> tuple[MagicMock, AsyncMock]:
    """Create a mock google-genai Client whose aio.models.generate_content is an AsyncMock."""
    mock_generate = AsyncMock()
    if isinstance(responses, Exception):
        mock_generate.side_effect = responses
    else:
        mock_generate.side_effect = responses

    mock_client = MagicMock()
    mock_client.aio.models.generate_content = mock_generate
    return mock_client, mock_generate


async def test_get_recent_logs_by_ip_returns_consecutive_failed_passwords(
    db_session: AsyncSession,
) -> None:
    """Tool query should return recent summaries filtered to the target IP."""
    base_ts = datetime(2026, 12, 26, 9, 0, 0, tzinfo=UTC)
    attacker_ip = "203.0.113.42"
    benign_ip = "192.0.2.15"

    events = [
        LogEvent(
            source_type="sshd",
            raw_log=f"Failed password attempt #{idx} from {attacker_ip}",
            src_ip=attacker_ip,
            dest_port=22,
            event_action="failed_password",
            log_timestamp=base_ts + timedelta(seconds=idx * 2),
        )
        for idx in range(5)
    ]
    events.append(
        LogEvent(
            source_type="sshd",
            raw_log=f"Accepted publickey for deploy from {benign_ip}",
            src_ip=benign_ip,
            dest_port=22,
            event_action="accepted_publickey",
            log_timestamp=base_ts + timedelta(seconds=20),
        )
    )
    db_session.add_all(events)
    await db_session.commit()

    all_attacker_logs = await get_recent_logs_by_ip(db_session, src_ip=attacker_ip, limit=10)
    assert len(all_attacker_logs) == 5
    assert all(entry["source_type"] == "sshd" for entry in all_attacker_logs)
    assert all(entry["dest_port"] == 22 for entry in all_attacker_logs)
    assert all(entry["event_action"] == "failed_password" for entry in all_attacker_logs)
    # Ordered newest first
    timestamps = [entry["log_timestamp"] for entry in all_attacker_logs]
    assert timestamps == sorted(timestamps, reverse=True)

    limited_logs = await get_recent_logs_by_ip(db_session, src_ip=attacker_ip, limit=3)
    assert len(limited_logs) == 3


async def test_triage_log_event_function_calling_and_persistence(
    db_session: AsyncSession,
) -> None:
    """Agent should execute get_recent_logs_by_ip, validate TriageOutput, and persist it."""
    base_ts = datetime(2026, 12, 26, 9, 10, 0, tzinfo=UTC)
    attacker_ip = "203.0.113.42"

    events = [
        LogEvent(
            source_type="sshd",
            raw_log=(
                "Dec 26 09:10:01 bastion-01 sshd[10412]: "
                f"Failed password for invalid user admin from {attacker_ip} port {54320 + idx} ssh2"
            ),
            src_ip=attacker_ip,
            dest_port=22,
            event_action="failed_password",
            log_timestamp=base_ts + timedelta(seconds=idx),
        )
        for idx in range(4)
    ]
    db_session.add_all(events)
    await db_session.commit()
    target_event = events[-1]
    await db_session.refresh(target_event)

    expected_output = TriageOutput(
        severity=Severity.HIGH,
        attack_type="ssh_brute_force",
        summary="4 rapid consecutive SSH password failures from 203.0.113.42.",
        recommended_action="nft add rule inet filter input ip saddr 203.0.113.42 drop",
        confidence_score=0.95,
    )

    mock_client, mock_generate = _build_mock_genai_client(
        [
            _make_function_call_response(
                name="get_recent_logs_by_ip",
                args={"src_ip": attacker_ip, "limit": 10},
            ),
            _make_structured_response(expected_output),
        ]
    )

    test_settings = Settings(gemini_api_key="test-key", gemini_model="gemini-helium")
    saved = await triage_log_event(
        db_session,
        target_event,
        client=mock_client,
        app_settings=test_settings,
    )

    assert mock_generate.await_count == 2

    # Verify config sent to Gemini includes prompt-injection defense, tools, and schema.
    first_call_kwargs = mock_generate.await_args_list[0].kwargs
    assert first_call_kwargs["model"] == "gemini-helium"
    config: types.GenerateContentConfig = first_call_kwargs["config"]
    assert config.system_instruction == SYSTEM_INSTRUCTION
    assert "untrusted" in SYSTEM_INSTRUCTION.lower()
    assert config.response_mime_type == "application/json"
    assert config.response_schema is TriageOutput
    assert config.tools is not None
    assert config.tools[0].function_declarations is not None
    assert config.tools[0].function_declarations[0].name == "get_recent_logs_by_ip"

    # Verify conversation history passed to the second call includes DB tool results.
    second_call_contents: list[types.Content] = mock_generate.await_args_list[1].kwargs["contents"]
    assert len(second_call_contents) == 3
    tool_response_part = second_call_contents[2].parts[0]
    assert tool_response_part.function_response is not None
    assert tool_response_part.function_response.name == "get_recent_logs_by_ip"
    tool_payload = tool_response_part.function_response.response
    assert tool_payload is not None
    assert tool_payload["src_ip"] == attacker_ip
    assert tool_payload["count"] == 4
    assert len(tool_payload["logs"]) == 4

    # Verify persisted TriageResult record in DB.
    assert saved.log_event_id == target_event.id
    assert saved.severity == "HIGH"
    assert saved.attack_type == "ssh_brute_force"
    assert "nft add rule" in saved.recommended_action
    assert saved.confidence_score == 0.95

    persisted = (
        await db_session.execute(
            select(TriageResult).where(TriageResult.log_event_id == target_event.id)
        )
    ).scalar_one()
    assert persisted.id == saved.id


async def test_triage_loop_enforces_max_tool_calls_limit(db_session: AsyncSession) -> None:
    """Tool loop should cap repeated function calls and finalize without tools."""
    event = LogEvent(
        source_type="sshd",
        raw_log="Dec 26 09:10:01 h1 sshd[1]: Failed password for root from 203.0.113.42 port 50000",
        src_ip="203.0.113.42",
        dest_port=22,
        event_action="failed_password",
    )
    db_session.add(event)
    await db_session.commit()
    await db_session.refresh(event)

    final_output = TriageOutput(
        severity=Severity.MEDIUM,
        attack_type="ssh_auth_failure",
        summary="Finalized after reaching tool call limit.",
        recommended_action="Monitor 203.0.113.42 for further attempts.",
        confidence_score=0.72,
    )

    mock_client, mock_generate = _build_mock_genai_client(
        [
            _make_function_call_response(
                name="get_recent_logs_by_ip",
                args={"src_ip": "203.0.113.42"},
                call_id="c1",
            ),
            _make_function_call_response(
                name="get_recent_logs_by_ip",
                args={"src_ip": "203.0.113.42"},
                call_id="c2",
            ),
            _make_structured_response(final_output),
        ]
    )

    test_settings = Settings(gemini_api_key="test-key", gemini_model="gemini-helium")
    saved = await triage_log_event(
        db_session,
        event,
        client=mock_client,
        app_settings=test_settings,
        max_tool_calls=2,
    )

    assert mock_generate.await_count == 3
    assert mock_generate.await_args_list[2].kwargs["config"].tools is None
    assert saved.severity == "MEDIUM"


async def test_triage_api_endpoint_success_and_overwrite(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    """POST /api/v1/logs/{id}/triage should persist, nest in GET responses, and overwrite."""
    ingest_res = await client.post(
        "/api/v1/logs",
        json={
            "logs": [
                (
                    "Dec 26 09:10:01 h1 sshd[1]: "
                    "Failed password for root from 203.0.113.42 port 50001 ssh2"
                ),
                (
                    "Dec 26 09:10:02 h1 sshd[2]: "
                    "Failed password for root from 203.0.113.42 port 50002 ssh2"
                ),
                (
                    "Dec 26 09:10:03 h1 sshd[3]: "
                    "Failed password for root from 203.0.113.42 port 50003 ssh2"
                ),
            ]
        },
    )
    assert ingest_res.status_code == 201
    target_id: int = ingest_res.json()[-1]["id"]

    first_output = TriageOutput(
        severity=Severity.HIGH,
        attack_type="ssh_brute_force",
        summary="Multiple failed SSH root password attempts from 203.0.113.42.",
        recommended_action="nft add rule inet filter input ip saddr 203.0.113.42 drop",
        confidence_score=0.91,
    )
    second_output = TriageOutput(
        severity=Severity.CRITICAL,
        attack_type="ssh_brute_force",
        summary="Escalated active SSH brute force from 203.0.113.42.",
        recommended_action="nft add rule inet filter input ip saddr 203.0.113.42 drop",
        confidence_score=0.98,
    )

    mock_client_1, _ = _build_mock_genai_client(
        [
            _make_function_call_response(
                name="get_recent_logs_by_ip",
                args={"src_ip": "203.0.113.42", "limit": 10},
            ),
            _make_structured_response(first_output),
        ]
    )
    mock_client_2, _ = _build_mock_genai_client([_make_structured_response(second_output)])

    test_settings = Settings(gemini_api_key="fake-key", gemini_model="gemini-helium")

    with (
        patch("app.services.agent.get_settings", return_value=test_settings),
        patch(
            "app.services.agent.create_genai_client",
            side_effect=[mock_client_1, mock_client_2],
        ),
    ):
        first_res = await client.post(f"/api/v1/logs/{target_id}/triage")
        assert first_res.status_code == 200
        first_body = first_res.json()
        assert first_body["log_event_id"] == target_id
        assert first_body["severity"] == "HIGH"
        assert first_body["attack_type"] == "ssh_brute_force"

        # Verify GET /api/v1/logs/{id} and GET /api/v1/logs nest triage_result properly.
        detail_res = await client.get(f"/api/v1/logs/{target_id}")
        assert detail_res.status_code == 200
        assert detail_res.json()["triage_result"]["severity"] == "HIGH"

        list_res = await client.get("/api/v1/logs")
        assert list_res.status_code == 200
        items_by_id = {item["id"]: item for item in list_res.json()["items"]}
        assert items_by_id[target_id]["triage_result"]["severity"] == "HIGH"
        untriaged_ids = [item_id for item_id in items_by_id if item_id != target_id]
        assert all(items_by_id[item_id]["triage_result"] is None for item_id in untriaged_ids)

        # Re-running triage overwrites the existing TriageResult in place.
        second_res = await client.post(f"/api/v1/logs/{target_id}/triage")
        assert second_res.status_code == 200
        second_body = second_res.json()
        assert second_body["id"] == first_body["id"]
        assert second_body["severity"] == "CRITICAL"
        assert second_body["confidence_score"] == 0.98

    all_results = list((await db_session.execute(select(TriageResult))).scalars().all())
    assert len(all_results) == 1


async def test_triage_api_endpoint_not_found(client: AsyncClient) -> None:
    """POST /api/v1/logs/{id}/triage should return 404 for unknown log IDs."""
    response = await client.post("/api/v1/logs/99999/triage")

    assert response.status_code == 404
    assert "99999" in response.json()["detail"]


async def test_triage_api_endpoint_missing_api_key_returns_503(client: AsyncClient) -> None:
    """POST /api/v1/logs/{id}/triage should return 503 when GEMINI_API_KEY is unset."""
    ingest_res = await client.post(
        "/api/v1/logs",
        json={
            "logs": (
                "Dec 26 09:10:01 h1 sshd[1]: "
                "Failed password for root from 203.0.113.42 port 50001 ssh2"
            )
        },
    )
    assert ingest_res.status_code == 201
    log_id: int = ingest_res.json()[0]["id"]

    empty_key_settings = Settings(gemini_api_key="", gemini_model="gemini-helium")
    with patch("app.services.agent.get_settings", return_value=empty_key_settings):
        response = await client.post(f"/api/v1/logs/{log_id}/triage")

    assert response.status_code == 503
    assert "GEMINI_API_KEY" in response.json()["detail"]


async def test_triage_api_endpoint_upstream_error_returns_503(client: AsyncClient) -> None:
    """POST /api/v1/logs/{id}/triage should return 503 when Gemini API raises an error."""
    ingest_res = await client.post(
        "/api/v1/logs",
        json={
            "logs": (
                "Dec 26 09:20:01 fw-01 kernel: [nft-drop] "
                "IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 PROTO=TCP DPT=445 SYN"
            )
        },
    )
    assert ingest_res.status_code == 201
    log_id: int = ingest_res.json()[0]["id"]

    mock_client, _ = _build_mock_genai_client(RuntimeError("upstream service unavailable"))
    test_settings = Settings(gemini_api_key="fake-key", gemini_model="gemini-helium")

    with (
        patch("app.services.agent.get_settings", return_value=test_settings),
        patch("app.services.agent.create_genai_client", return_value=mock_client),
    ):
        response = await client.post(f"/api/v1/logs/{log_id}/triage")

    assert response.status_code == 503
    assert "Gemini API" in response.json()["detail"]


async def test_ingest_auto_triage_false_and_true(client: AsyncClient) -> None:
    """POST /api/v1/logs should only run background triage when auto_triage=true."""
    raw_log = (
        "Dec 26 09:20:01 fw-01 kernel: [nft-drop] "
        "IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 PROTO=TCP SPT=49821 DPT=3389 SYN"
    )
    output = TriageOutput(
        severity=Severity.HIGH,
        attack_type="port_scan",
        summary="Dropped TCP SYN targeting RDP port 3389.",
        recommended_action="nft add rule inet filter input ip saddr 203.0.113.55 drop",
        confidence_score=0.89,
    )
    mock_client, mock_generate = _build_mock_genai_client([_make_structured_response(output)])
    test_settings = Settings(gemini_api_key="fake-key", gemini_model="gemini-helium")

    with (
        patch("app.services.agent.get_settings", return_value=test_settings),
        patch("app.services.agent.create_genai_client", return_value=mock_client),
    ):
        # Default auto_triage=false should not invoke Gemini.
        default_res = await client.post("/api/v1/logs", json={"logs": raw_log})
        assert default_res.status_code == 201
        default_id: int = default_res.json()[0]["id"]
        assert mock_generate.await_count == 0

        detail_default = await client.get(f"/api/v1/logs/{default_id}")
        assert detail_default.status_code == 200
        assert detail_default.json()["triage_result"] is None

        # auto_triage=true triggers background triage and persists TriageResult.
        auto_res = await client.post(
            "/api/v1/logs",
            params={"auto_triage": "true"},
            json={"logs": raw_log},
        )
        assert auto_res.status_code == 201
        auto_id: int = auto_res.json()[0]["id"]

    assert mock_generate.await_count == 1
    detail_auto = await client.get(f"/api/v1/logs/{auto_id}")
    assert detail_auto.status_code == 200
    assert detail_auto.json()["triage_result"] is not None
    assert detail_auto.json()["triage_result"]["attack_type"] == "port_scan"
    assert detail_auto.json()["triage_result"]["severity"] == "HIGH"


async def test_triage_falls_back_on_503_and_429(db_session: AsyncSession) -> None:
    """Agent should switch to GEMINI_FALLBACK_MODEL on 503 UNAVAILABLE and 429 errors."""
    event = LogEvent(
        source_type="nftables",
        raw_log=(
            "Dec 26 09:20:01 fw-01 kernel: [nft-drop] "
            "IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 PROTO=TCP DPT=445 SYN"
        ),
        src_ip="203.0.113.55",
        dest_port=445,
        event_action="dropped",
    )
    db_session.add(event)
    await db_session.commit()
    await db_session.refresh(event)

    fallback_output = TriageOutput(
        severity=Severity.HIGH,
        attack_type="smb_scan",
        summary="SMB port 445 SYN probe dropped by nftables.",
        recommended_action="nft add rule inet filter input ip saddr 203.0.113.55 drop",
        confidence_score=0.9,
    )

    test_settings = Settings(
        gemini_api_key="test-key",
        gemini_model="gemini-helium",
        gemini_fallback_model="gemini-3.5-flash-lite",
    )

    for error in (
        genai_errors.ServerError(
            503,
            {"error": {"code": 503, "status": "UNAVAILABLE", "message": "Overloaded"}},
        ),
        genai_errors.ClientError(
            429,
            {"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": "Quota exceeded"}},
        ),
    ):
        mock_generate = AsyncMock(
            side_effect=[error, _make_structured_response(fallback_output)]
        )
        mock_client = MagicMock()
        mock_client.aio.models.generate_content = mock_generate

        saved = await triage_log_event(
            db_session,
            event,
            client=mock_client,
            app_settings=test_settings,
        )

        assert mock_generate.await_count == 2
        assert mock_generate.await_args_list[0].kwargs["model"] == "gemini-helium"
        assert mock_generate.await_args_list[1].kwargs["model"] == "gemini-3.5-flash-lite"
        assert saved.attack_type == "smb_scan"


async def test_triage_extracts_parts_without_non_text_warning(
    db_session: AsyncSession,
    caplog: Any,
) -> None:
    """Function calls and text should be read from candidate parts without SDK warnings."""
    event = LogEvent(
        source_type="sshd",
        raw_log="Dec 26 09:10:01 h1 sshd[1]: Failed password for root from 203.0.113.42 port 50000",
        src_ip="203.0.113.42",
        dest_port=22,
        event_action="failed_password",
    )
    db_session.add(event)
    await db_session.commit()
    await db_session.refresh(event)

    output = TriageOutput(
        severity=Severity.LOW,
        attack_type="single_auth_failure",
        summary="Single failed password event with no prior history.",
        recommended_action="Monitor source IP for additional failed logins.",
        confidence_score=0.8,
    )

    # Response with both a thought/text part and a function_call part
    mixed_fc_response = types.GenerateContentResponse(
        candidates=[
            types.Candidate(
                content=types.Content(
                    role="model",
                    parts=[
                        types.Part(text="Checking IP history first.", thought=True),
                        types.Part(
                            function_call=types.FunctionCall(
                                id="call-mixed",
                                name="get_recent_logs_by_ip",
                                args={"src_ip": "203.0.113.42"},
                            )
                        ),
                    ],
                )
            )
        ]
    )
    thought_plus_json_response = types.GenerateContentResponse(
        candidates=[
            types.Candidate(
                content=types.Content(
                    role="model",
                    parts=[
                        types.Part(text="Only one log entry found.", thought=True),
                        types.Part.from_text(text=output.model_dump_json()),
                    ],
                )
            )
        ]
    )

    mock_client, _ = _build_mock_genai_client([mixed_fc_response, thought_plus_json_response])
    test_settings = Settings(gemini_api_key="test-key", gemini_model="gemini-helium")

    with caplog.at_level("WARNING"):
        saved = await triage_log_event(
            db_session,
            event,
            client=mock_client,
            app_settings=test_settings,
        )

    assert saved.severity == "LOW"
    assert "non-text parts" not in caplog.text

