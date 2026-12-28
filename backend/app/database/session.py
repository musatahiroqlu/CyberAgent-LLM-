"""SQLAlchemy database engine and session management (SQLite)."""
from __future__ import annotations

import logging
from typing import Generator

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import settings

logger = logging.getLogger(__name__)


def _build_sqlite_url() -> str:
    settings.ensure_directories()
    db_path = settings.database_path.resolve().as_posix()
    return f"sqlite:///{db_path}"


engine = create_engine(
    _build_sqlite_url(),
    connect_args={"check_same_thread": False, "timeout": 30},
    future=True,
)


@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA busy_timeout=5000")
    cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class Base(DeclarativeBase):
    """Base declarative class for all ORM models."""


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _add_missing_columns() -> None:
    """Additive schema upgrade for existing SQLite databases.

    create_all() never alters a table that already exists, so a column added to a model
    later is missing from older databases. Add such columns in place; a NOT NULL column
    needs a server_default to be added this way.
    """
    with engine.begin() as conn:
        # Inspect on the connection that alters, so it sees the schema it is changing.
        inspector = inspect(conn)
        existing_tables = set(inspector.get_table_names())
        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue
            present = {c["name"] for c in inspector.get_columns(table.name)}
            added = False
            for column in table.columns:
                if column.name in present:
                    continue
                ddl = f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {column.type.compile(dialect=engine.dialect)}'
                default = column.server_default.arg if column.server_default is not None else None
                if default is not None:
                    ddl += " DEFAULT '" + str(default).replace("'", "''") + "'"
                if not column.nullable:
                    if default is None:
                        logger.warning("Cannot add NOT NULL column %s.%s without a server default.", table.name, column.name)
                        continue
                    ddl += " NOT NULL"
                conn.execute(text(ddl))
                added = True
                logger.info("Schema upgrade: added column %s.%s", table.name, column.name)
            if added:
                for index in table.indexes:
                    index.create(bind=conn, checkfirst=True)


def init_db() -> None:
    """Create database tables if they do not exist, then add any newly modelled columns."""
    from app.models import entities  # noqa: F401
    Base.metadata.create_all(bind=engine)
    _add_missing_columns()
