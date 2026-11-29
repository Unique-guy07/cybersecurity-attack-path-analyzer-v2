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
    vuln_cache_path: str | None = None
    vuln_fixtures_dir: str | None = None
    nvd_api_key: str | None = None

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
        cache_path = os.getenv("APA_VULN_CACHE_PATH", "").strip() or None
        fixtures_dir = os.getenv("APA_VULN_FIXTURES_DIR", "").strip() or None
        nvd_api_key = os.getenv("NVD_API_KEY", "").strip() or None
        return cls(
            enable_live_collection=raw_live in {"1", "true", "yes"},
            max_upload_bytes=size,
            cors_origins=origins,
            vuln_cache_path=cache_path,
            vuln_fixtures_dir=fixtures_dir,
            nvd_api_key=nvd_api_key,
        )
