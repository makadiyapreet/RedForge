"""
RedForge — Database Connection
Async SQLAlchemy engine and session management.
"""

from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase

from backend.config import settings


class Base(DeclarativeBase):
    """SQLAlchemy declarative base for all models."""
    pass


# Create async engine
engine = create_async_engine(
    settings.database_url,
    echo=False,
    future=True,
)

# Session factory
async_session = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def init_db():
    """Create all database tables and run lightweight migrations."""
    async with engine.begin() as conn:
        # Import models to ensure they're registered
        from backend.database import models  # noqa: F401
        await conn.run_sync(Base.metadata.create_all)

        # Lightweight column migrations for existing tables
        await conn.run_sync(_run_migrations)


def _run_migrations(connection):
    """Add missing columns to existing tables (SQLite compatible)."""
    import sqlalchemy as sa
    from sqlalchemy import inspect, text

    inspector = inspect(connection)

    # Findings table migrations
    if "findings" in inspector.get_table_names():
        existing_cols = {col["name"] for col in inspector.get_columns("findings")}
        migrations = {
            "status": "ALTER TABLE findings ADD COLUMN status VARCHAR(30) DEFAULT 'open'",
            "assigned_to": "ALTER TABLE findings ADD COLUMN assigned_to VARCHAR(100)",
            "notes": "ALTER TABLE findings ADD COLUMN notes TEXT DEFAULT ''",
            "cwe_id": "ALTER TABLE findings ADD COLUMN cwe_id VARCHAR(20)",
        }
        for col_name, sql in migrations.items():
            if col_name not in existing_cols:
                try:
                    connection.execute(text(sql))
                except Exception:
                    pass  # Column might already exist


async def get_db() -> AsyncSession:
    """Dependency for FastAPI — yields a database session."""
    async with async_session() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
