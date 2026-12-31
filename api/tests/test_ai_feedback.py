from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from loupe_api.config import Settings
from loupe_api.db import build_engine
from loupe_api.main import create_app


def _auth_header(client: TestClient, email: str = "ai-user@example.com") -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "Password123!"},
    )
    assert resp.status_code == 201
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_ai_feedback_503_when_disabled() -> None:
    cfg = Settings(
        DATABASE_URL="sqlite:///:memory:",
        JWT_SECRET="test-jwt-secret-key-at-least-32-bytes-long",
    )
    app = create_app(settings=cfg, engine=build_engine(cfg.database_url))
    with TestClient(app) as client:
        headers = _auth_header(client)
        resp = client.post(
            "/api/v1/ai/feedback",
            headers=headers,
            json={"metrics": {"overall_tone": 78, "redness_calm": 71}},
        )
        assert resp.status_code == 503


def test_ai_feedback_byo_key_and_image_stripping() -> None:
    cfg = Settings(
        DATABASE_URL="sqlite:///:memory:",
        JWT_SECRET="test-jwt-secret-key-at-least-32-bytes-long",
        AI_BASE_URL="https://ai.example.test/v1/",
        AI_MODEL="test-cosmetic-model",
    )
    app = create_app(settings=cfg, engine=build_engine(cfg.database_url))

    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = {
        "model": "test-cosmetic-model",
        "choices": [
            {
                "message": {
                    "content": "Overall appearance looks even and calm; keep a gentle hydrating routine."
                }
            }
        ],
    }

    with patch("loupe_api.routers.ai.httpx.post", return_value=mock_resp) as mock_post:
        with TestClient(app) as client:
            headers = _auth_header(client)
            # Without either server key or BYO header -> 503
            missing_key = client.post(
                "/api/v1/ai/feedback",
                headers=headers,
                json={"metrics": {"overall_tone": 78}},
            )
            assert missing_key.status_code == 503

            # With BYO X-AI-Api-Key header -> 200
            headers["X-AI-Api-Key"] = "byo-user-key-123"
            resp = client.post(
                "/api/v1/ai/feedback",
                headers=headers,
                json={
                    "body_site_label": "Left cheek",
                    "metrics": {
                        "overall_tone": 78,
                        "redness_calm": 71,
                        "raw10_image_b64": "SHOULD_BE_STRIPPED",
                        "long_blob": "x" * 600,
                    },
                    "longitudinal_deltas": {"evenness": 3.5},
                    "user_question": "What changed this week?",
                },
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["stateless"] is True
            assert body["model"] == "test-cosmetic-model"
            assert "Cosmetic appearance insights only" in body["disclaimer"]
            assert "even and calm" in body["summary"]

    args, kwargs = mock_post.call_args
    assert args[0] == "https://ai.example.test/v1/chat/completions"
    assert kwargs["headers"] == {"Authorization": "Bearer byo-user-key-123"}
    sent_payload = kwargs["json"]
    user_json = json.loads(sent_payload["messages"][1]["content"])
    assert user_json["metrics"] == {"overall_tone": 78, "redness_calm": 71}
    assert "raw10_image_b64" not in user_json["metrics"]
    assert "long_blob" not in user_json["metrics"]
