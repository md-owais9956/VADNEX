"""Loads and saves RuntimeSettings (a single JSON row in the settings table)."""

from __future__ import annotations

import logging
import threading
from datetime import UTC, datetime

from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker

from app.models import Setting
from app.schemas.settings import RuntimeSettings

log = logging.getLogger("netscope.settings")

_KEY = "runtime"


class SettingsStore:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._factory = session_factory
        self._lock = threading.Lock()
        self._cached: RuntimeSettings | None = None

    def get(self) -> RuntimeSettings:
        with self._lock:
            if self._cached is None:
                self._cached = self._load()
            return self._cached

    def _load(self) -> RuntimeSettings:
        with self._factory() as db:
            row = db.get(Setting, _KEY)
            if row is None:
                return RuntimeSettings()
            try:
                return RuntimeSettings.model_validate(row.value)
            except ValidationError as exc:
                # A settings row from an older version: keep defaults, log why.
                log.warning("stored settings are invalid, using defaults: %s", exc)
                return RuntimeSettings()

    def save(self, settings: RuntimeSettings) -> RuntimeSettings:
        with self._lock, self._factory() as db:
            row = db.get(Setting, _KEY)
            value = settings.model_dump(mode="json")
            now = datetime.now(UTC)
            if row is None:
                db.add(Setting(key=_KEY, value=value, updated_at=now))
            else:
                row.value = value
                row.updated_at = now
            db.commit()
            self._cached = settings
            return settings
