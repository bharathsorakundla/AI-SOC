# backend/api/database.py
import logging
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import StaticPool

# Database configuration
DATABASE_URL = "sqlite:///./ai_soc.db"

# Configure logging for the database layer
logger = logging.getLogger("backend.api.database")

# Create engine with SQLite specifics for multi-threaded FastAPI usage
engine = create_engine(
    DATABASE_URL,
    connect_args={
        "check_same_thread": False,
        "timeout": 30,
    },
)

class Base(DeclarativeBase):
    """SQLAlchemy 2.0 Declarative Base with type-hinting support."""
    pass

def init_db():
    """Initializes the database schema."""
    try:
        import backend.api.db_models  # Ensure models are registered
        Base.metadata.create_all(bind=engine)
        logger.info("Database tables initialized successfully.")
    except Exception as e:
        logger.error(f"Failed to initialize database: {str(e)}")
        raise

