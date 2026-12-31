import os
from collections.abc import AsyncGenerator

from sqlalchemy import Connection, inspect, text
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:////data/ssc.db")

engine = create_async_engine(DATABASE_URL, echo=False)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session


def _add_missing_columns(conn: Connection) -> None:
    """Upgrade the tables of an existing database, which create_all leaves as is."""
    columns = {column["name"] for column in inspect(conn).get_columns("scans")}
    if "scheduled" not in columns:
        conn.execute(
            text("ALTER TABLE scans ADD COLUMN scheduled BOOLEAN DEFAULT 0 NOT NULL")
        )


async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_add_missing_columns)
