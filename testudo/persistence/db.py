# SPDX-License-Identifier: Apache-2.0
"""Motore, sessioni e risoluzione del percorso del database.

La risoluzione del percorso ha una storia: era relativa alla directory di
avvio, e avviare il server da una cartella diversa creava silenziosamente un
database vuoto che veniva poi ripopolato con i dati dimostrativi. La
configurazione sembrava svanita senza alcun errore — in un'installazione
on-premise, con il cliente a chiedersi dove fossero finiti i propri endpoint.
Da qui la precedenza esplicita e il logging del percorso risolto.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

logger = logging.getLogger("testudo.persistence")

DB_FILENAME = "testudo.db"


class Base(DeclarativeBase):
    pass


def project_root() -> Path | None:
    """Radice del progetto, riconosciuta da `pyproject.toml`.

    Restituisce None quando il pacchetto e' installato (es. in site-packages):
    in quel caso non esiste una radice di progetto e il database non deve
    finire dentro l'installazione.
    """
    for candidate in Path(__file__).resolve().parents:
        if (candidate / "pyproject.toml").exists():
            return candidate
    return None


def user_data_dir() -> Path:
    """Directory dati dell'utente, secondo la convenzione XDG."""
    base = os.getenv("XDG_DATA_HOME") or (Path.home() / ".local" / "share")
    return Path(base) / "testudo"


def resolved_database_path() -> Path | None:
    """Percorso del file SQLite, o None se il backend non e' un file locale.

    Precedenza:
      1. TESTUDO_DATABASE_URL  — usata cosi' com'e' (unico modo per PostgreSQL)
      2. TESTUDO_DATA_DIR      — directory esplicita, risolta in assoluto
      3. radice del progetto   — <radice>/testudo.db
      4. directory dati utente — ~/.local/share/testudo/testudo.db
    """
    explicit_url = os.getenv("TESTUDO_DATABASE_URL")
    if explicit_url:
        if explicit_url.startswith("sqlite:///"):
            return Path(explicit_url.removeprefix("sqlite:///")).resolve()
        return None  # PostgreSQL o altro backend: nessun file

    data_dir = os.getenv("TESTUDO_DATA_DIR")
    if data_dir:
        return (Path(data_dir).expanduser().resolve()) / DB_FILENAME

    root = project_root()
    if root is not None:
        return root / DB_FILENAME

    return user_data_dir() / DB_FILENAME


def resolve_database_url() -> str:
    """URL del database secondo la precedenza documentata in `resolved_database_path`."""
    explicit_url = os.getenv("TESTUDO_DATABASE_URL")
    if explicit_url:
        return explicit_url

    path = resolved_database_path()
    assert path is not None  # senza TESTUDO_DATABASE_URL il backend e' sempre un file
    path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{path}"


def make_engine(url: str | None = None):
    target = url or resolve_database_url()
    kwargs = {"future": True}
    if target.startswith("sqlite"):
        # SQLite: le sessioni possono attraversare i thread del server ASGI.
        kwargs["connect_args"] = {"check_same_thread": False}
    return create_engine(target, **kwargs)


def init_schema(engine) -> None:
    """Crea le tabelle mancanti.

    TODO(V1): sostituire con Alembic (MIT, verificato). `create_all` non gestisce
    le migrazioni di schema su dati esistenti, che e' precisamente il problema di
    un'appliance on-premise gia' installata presso il cliente.
    """
    from testudo.persistence import models  # noqa: F401 — registra le tabelle

    Base.metadata.create_all(engine)


def make_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)
