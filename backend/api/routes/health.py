import logging
import time
from datetime import datetime, timezone

import paramiko
import requests
from fastapi import APIRouter, Depends
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.api.config import settings
from backend.api.session import get_db

router = APIRouter()
logger = logging.getLogger("backend.api.health")

_health_cache = {
    "timestamp": 0.0,
    "data": None,
}

CACHE_SECONDS = 30
SSH_TIMEOUT = 2
OLLAMA_TIMEOUT = 2


def _check_wazuh_and_agents() -> tuple[str, str, str]:
    """
    Perform the SSH/Wazuh health check in a separate worker thread
    to avoid blocking the FastAPI event loop.
    """
    wazuh_status = "offline"
    windows_agent = "offline"
    ubuntu_agent = "offline"

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        ssh.connect(
            hostname=settings.SSH_HOST,
            port=settings.SSH_PORT,
            username=settings.SSH_USER,
            password=settings.SSH_PASS,
            timeout=SSH_TIMEOUT,
            banner_timeout=SSH_TIMEOUT,
            auth_timeout=SSH_TIMEOUT,
        )
        wazuh_status = "connected"

        stdin, stdout, stderr = ssh.exec_command(
            "sudo -S -p '' /var/ossec/bin/agent_control -l"
        )
        stdout.channel.settimeout(SSH_TIMEOUT)
        stderr.channel.settimeout(SSH_TIMEOUT)

        stdin.write(settings.SSH_PASS + "\n")
        stdin.flush()

        try:
            output = stdout.read().decode(errors="replace")
        except Exception as e:
            logger.warning("Wazuh agent command timed out: %s", e)
            output = ""

        for line in output.splitlines():
            line_lower = line.lower()
            if "active" not in line_lower:
                continue

            # Match both current Wazuh agent names and legacy names
            if (
                "name: windows" in line_lower
                or "windows-client" in line_lower
                or "013" in line_lower
            ):
                windows_agent = "connected"

            if (
                "name: soc-server" in line_lower
                or "ubuntu-client" in line_lower
                or "000" in line_lower
            ):
                ubuntu_agent = "connected"

        logger.info(
            "Health check: Windows=%s Ubuntu=%s",
            windows_agent,
            ubuntu_agent,
        )

    except Exception as e:
        logger.warning("Wazuh health check failed: %s", e)

    finally:
        try:
            ssh.close()
        except Exception:
            pass

    return wazuh_status, windows_agent, ubuntu_agent


def _check_ollama() -> str:
    try:
        response = requests.get(
            f"{settings.OLLAMA_URL.rstrip('/')}/api/tags",
            timeout=OLLAMA_TIMEOUT,
        )
        return "connected" if response.status_code == 200 else "offline"
    except Exception as e:
        logger.warning("Ollama health check failed: %s", e)
        return "offline"


@router.get("/health", tags=["System"])
async def health_check(db: Session = Depends(get_db)):
    now = time.monotonic()

    if (
        _health_cache["data"] is not None
        and (now - _health_cache["timestamp"]) < CACHE_SECONDS
    ):
        return _health_cache["data"]

    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception as e:
        logger.warning("Database health check failed: %s", e)
        db_status = "offline"

    wazuh_status, windows_agent, ubuntu_agent = await run_in_threadpool(
        _check_wazuh_and_agents
    )
    ollama_status = await run_in_threadpool(_check_ollama)

    if wazuh_status != "connected":
        windows_agent = "offline"
        ubuntu_agent = "offline"

    overall_status = "online" if db_status == "connected" else "degraded"

    health_response = {
        "status": overall_status,
        "database": db_status,
        "wazuh": wazuh_status,
        "windows_agent": windows_agent,
        "ubuntu_agent": ubuntu_agent,
        "ollama": ollama_status,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    _health_cache["timestamp"] = now
    _health_cache["data"] = health_response

    return health_response