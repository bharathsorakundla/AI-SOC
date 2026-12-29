# backend/api/database.py

import logging

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Session

# ---------------------------------------------------------
# Database configuration
# ---------------------------------------------------------

DATABASE_URL = "sqlite:///./ai_soc.db"

# ---------------------------------------------------------
# Logging
# ---------------------------------------------------------

logger = logging.getLogger("backend.api.database")

# ---------------------------------------------------------
# SQLAlchemy engine
# ---------------------------------------------------------

engine = create_engine(
    DATABASE_URL,
    connect_args={
        "check_same_thread": False,
        "timeout": 30,
    },
)

# ---------------------------------------------------------
# Declarative Base
# ---------------------------------------------------------

class Base(DeclarativeBase):
    """SQLAlchemy 2.0 Declarative Base."""
    pass


# ---------------------------------------------------------
# Database session factory
# ---------------------------------------------------------

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)


# ---------------------------------------------------------
# FastAPI database dependency
# ---------------------------------------------------------

def get_db():
    """
    Provide a database session for a FastAPI request.

    The session is always closed after the request finishes.
    """

    db: Session = SessionLocal()

    try:
        yield db

    finally:
        db.close()


# ---------------------------------------------------------
# Database initialization
# ---------------------------------------------------------

def init_db():
    """
    Initialize the database schema.
    """

    try:
        # Ensure all SQLAlchemy models are registered
        import backend.api.db_models

        Base.metadata.create_all(bind=engine)

        logger.info(
            "Database tables initialized successfully."
        )

    except Exception as e:
        logger.error(
            f"Failed to initialize database: {str(e)}"
        )
        raise