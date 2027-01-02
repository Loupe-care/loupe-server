from __future__ import annotations

import json
import logging
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, status

from loupe_api.config import Settings
from loupe_api.db import User
from loupe_api.ratelimit import rate_limit
from loupe_api.schemas import AiFeedbackRequest, AiFeedbackResponse
from loupe_api.security import get_app_settings, get_current_user

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])

COSMETIC_DISCLAIMER = (
    "Cosmetic appearance insights only — not a medical evaluation, diagnosis, "
    "or treatment recommendation. Consult a qualified healthcare professional "
    "for any skin health concerns."
)

SYSTEM_PROMPT = (
    "You are Artaria Loupe's cosmetic skin appearance assistant. "
    "Provide concise, practical, cosmetic-appearance observations and gentle skincare "
    "routine suggestions based strictly on the provided numeric metrics and trends. "
    "Never diagnose diseases, prescribe medications, or make medical claims. "
    "Do not speculate about hidden conditions. Keep your response under 220 words."
)

_IMAGE_FIELD_MARKERS = ("image", "raw10", "jpeg", "png", "base64", "b64", "bitmap", "pixels")


def _sanitize_metrics(data: dict[str, Any]) -> dict[str, Any]:
    """Strip any raw image/binary blobs so the gateway remains strictly stateless text/metrics."""
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        key_l = str(key).lower()
        if any(marker in key_l for marker in _IMAGE_FIELD_MARKERS):
            continue
        if isinstance(value, str) and len(value) > 512:
            continue
        if isinstance(value, (bytes, bytearray)):
            continue
        if isinstance(value, dict):
            cleaned[key] = _sanitize_metrics(value)
        elif isinstance(value, (int, float, bool, str)) or value is None:
            cleaned[key] = value
        elif isinstance(value, list):
            if len(value) <= 64 and all(
                isinstance(x, (int, float, bool, str)) or x is None for x in value
            ):
                cleaned[key] = value
    return cleaned


@router.post(
    "/feedback",
    response_model=AiFeedbackResponse,
    dependencies=[Depends(rate_limit("ai:feedback", bucket="ai"))],
)
def generate_ai_feedback(
    body: AiFeedbackRequest,
    x_ai_api_key: str | None = Header(default=None, alias="X-AI-Api-Key"),
    _current_user: User = Depends(get_current_user),
    settings: Settings = Depends(get_app_settings),
) -> AiFeedbackResponse:
    if not settings.ai_feedback_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI Feedback Gateway is not enabled on this server",
        )

    api_key = (x_ai_api_key or "").strip() or settings.ai_api_key.strip()
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No AI API key configured (provide X-AI-Api-Key or server AI_API_KEY)",
        )

    sanitized_metrics = _sanitize_metrics(body.metrics)
    sanitized_deltas = (
        _sanitize_metrics(body.longitudinal_deltas)
        if body.longitudinal_deltas is not None
        else None
    )

    user_context: dict[str, Any] = {"metrics": sanitized_metrics}
    if body.body_site_label:
        user_context["body_site"] = body.body_site_label
    if sanitized_deltas:
        user_context["longitudinal_deltas"] = sanitized_deltas
    if body.user_question:
        user_context["question"] = body.user_question

    endpoint = f"{settings.ai_base_url.rstrip('/')}/chat/completions"
    request_payload = {
        "model": settings.ai_model,
        "temperature": 0.3,
        "max_tokens": 450,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(user_context, ensure_ascii=True)},
        ],
    }

    try:
        resp = httpx.post(
            endpoint,
            json=request_payload,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=settings.ai_timeout_seconds,
        )
        resp.raise_for_status()
        data = resp.json()
    except httpx.HTTPError as exc:
        logger.warning("AI gateway upstream request failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream AI feedback provider request failed",
        ) from exc
    except Exception as exc:
        logger.warning("AI gateway invalid upstream response: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Invalid response from AI feedback provider",
        ) from exc

    choices = data.get("choices") or []
    summary = ""
    if choices and isinstance(choices[0], dict):
        message = choices[0].get("message") or {}
        if isinstance(message, dict):
            summary = str(message.get("content") or "").strip()

    if not summary:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="AI feedback provider returned an empty response",
        )

    return AiFeedbackResponse(
        model=str(data.get("model") or settings.ai_model),
        summary=summary,
        disclaimer=COSMETIC_DISCLAIMER,
        stateless=True,
    )
