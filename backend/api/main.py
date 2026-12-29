import uvicorn
import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

# ---------------------------------------------------------
# Backend configuration / database
# ---------------------------------------------------------

from backend.api.config import settings
from backend.api.database import init_db

# ---------------------------------------------------------
# API routes
# ---------------------------------------------------------

from backend.api.routes import (
    incidents,
    reports,
    analysis,
    health,
    alerts,
    auth,
    ioc,
    agents,
    metrics,
)

# ---------------------------------------------------------
# Logging
# ---------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

logger = logging.getLogger("backend.api.main")

# ---------------------------------------------------------
# Initialize database
# ---------------------------------------------------------

init_db()

# ---------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Enterprise AI-SOC V2 REST API",
)

# ---------------------------------------------------------
# CORS
# ---------------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------
# Global exception handler
# ---------------------------------------------------------

@app.exception_handler(Exception)
async def global_exception_handler(
    request: Request,
    exc: Exception,
):
    logger.error(
        f"Unhandled Exception in backend.api: {str(exc)}",
        exc_info=True,
    )

    return JSONResponse(
        status_code=500,
        content={
            "message": "A critical system error occurred.",
            "detail": str(exc),
        },
    )


# ---------------------------------------------------------
# Register API routers
# ---------------------------------------------------------

app.include_router(
    auth.router,
    prefix=settings.API_V1_STR,
)

app.include_router(
    health.router,
    prefix=settings.API_V1_STR,
)

app.include_router(
    alerts.router,
    prefix=f"{settings.API_V1_STR}/alerts",
)

app.include_router(
    incidents.router,
    prefix=settings.API_V1_STR,
)

app.include_router(
    reports.router,
    prefix=settings.API_V1_STR,
)

app.include_router(
    analysis.router,
    prefix=f"{settings.API_V1_STR}/analysis",
)

app.include_router(
    ioc.router,
    prefix=settings.API_V1_STR,
)

app.include_router(
    agents.router,
    prefix=f"{settings.API_V1_STR}/agents",
)

# ---------------------------------------------------------
# Metrics
# ---------------------------------------------------------

app.include_router(
    metrics.router,
    prefix=f"{settings.API_V1_STR}/metrics",
)


# ---------------------------------------------------------
# Uvicorn entry point
# ---------------------------------------------------------

if __name__ == "__main__":
    uvicorn.run(
        "backend.api.main:app",
        host="0.0.0.0",
        port=8001,
        reload=True,
    )