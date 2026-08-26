# backend/api/session.py
import logging
from typing import Generator
from sqlalchemy.orm import sessionmaker, Session
from backend.api.database import engine

logger = logging.getLogger("backend.api.session")

# SessionLocal is the class used to create database sessions
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    expire_on_commit=False
)

def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency that provides a database session.
    Ensures the session is closed automatically after a request.
    """
    db = SessionLocal()
    try:
        yield db
    except Exception as e:
        logger.error(f"Database session error: {str(e)}")
        raise
    finally:
        db.close()

