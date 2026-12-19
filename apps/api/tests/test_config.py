from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_defaults_bind_to_loopback() -> None:
    s = Settings(_env_file=None)
    assert s.host == "127.0.0.1"
    assert s.database_url.startswith("sqlite:///")


def test_wildcard_cors_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(cors_origins=["*"], _env_file=None)


@pytest.mark.parametrize("port", [0, 70000])
def test_invalid_port_rejected(port: int) -> None:
    with pytest.raises(ValidationError):
        Settings(port=port, _env_file=None)


def test_env_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETSCOPE_PORT", "8123")
    assert Settings(_env_file=None).port == 8123
