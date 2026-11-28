"""Environment-backed API configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ApiSettings:
    api_prefix: str = "/api/v1"
    max_upload_bytes: int = 10 * 1024 * 1024
    enable_live_collection: bool = False
    cors_origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173")

    @classmethod
    def from_env(cls) -> "ApiSettings":
        raw_live = os.getenv("APA_ENABLE_LIVE_COLLECTION", "false").strip().lower()
        raw_size = os.getenv("APA_MAX_UPLOAD_BYTES", str(cls().max_upload_bytes))
        try:
            size = int(raw_size)
        except ValueError as exc:
            raise ValueError("APA_MAX_UPLOAD_BYTES must be an integer") from exc
        if size <= 0:
            raise ValueError("APA_MAX_UPLOAD_BYTES must be positive")
        raw_origins = os.getenv(
            "APA_CORS_ORIGINS",
            ",".join(cls().cors_origins),
        )
        origins = tuple(item.strip() for item in raw_origins.split(",") if item.strip())
        return cls(
            enable_live_collection=raw_live in {"1", "true", "yes"},
            max_upload_bytes=size,
            cors_origins=origins,
        )
