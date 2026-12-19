"""Run the API with ``python -m app`` using NETSCOPE_* settings."""

from __future__ import annotations

import uvicorn

from app.core.config import get_settings
from app.main import create_app


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        ws_max_size=settings.ws_max_message_bytes,
        timeout_graceful_shutdown=10,
    )


if __name__ == "__main__":
    main()
