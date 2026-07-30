import logging
import paramiko
import time
from fastapi import APIRouter, Depends
from datetime import datetime
from sqlalchemy.orm import Session
from sqlalchemy import text
from v2.api.session import get_db
from v2.api.config import settings

router = APIRouter()
logger = logging.getLogger("v2.api.health")
_health_cache = {
    "timestamp": 0,
    "data": None,
}

CACHE_SECONDS = 10
@router.get("/health", tags=["System"])
async def health_check(db: Session = Depends(get_db)):
    now = time.time()

    if (
        _health_cache["data"] is not None
        and now - _health_cache["timestamp"] < CACHE_SECONDS
    ):
        return _health_cache["data"]

    # Database
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception:
        db_status = "offline"

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    wazuh_status = "offline"
    windows_agent = "offline"
    ubuntu_agent = "offline"
    ollama = "offline"

    try:
        ssh.connect(
            hostname=settings.SSH_HOST,
            port=settings.SSH_PORT,
            username=settings.SSH_USER,
            password=settings.SSH_PASS,
            timeout=1,
            banner_timeout=1,
            auth_timeout=1,
        )

        wazuh_status = "connected"

        stdin, stdout, stderr = ssh.exec_command(
            "sudo -S /var/ossec/bin/agent_control -l"
        )

        stdin.write(settings.SSH_PASS + "\n")
        stdin.flush()

        output = stdout.read().decode()

        for line in output.splitlines():
            line = line.lower()

            if "windows-client" in line and "active" in line:
                windows_agent = "connected"

            if "ubuntu-client" in line and "active" in line:
                ubuntu_agent = "connected"
        logger.info(
            "Health check: Windows=%s Ubuntu=%s",
            windows_agent,
            ubuntu_agent,
        )
    except Exception as e:
        logger.warning(f"Wazuh health check failed: {e}")

    finally:
        ssh.close()

    try:
        import requests

        r = requests.get(
            f"{settings.OLLAMA_URL}/api/tags",
            timeout=2
        )

        if r.status_code == 200:
            ollama = "connected"

    except Exception:
        ollama = "offline"

    response = {
        "status": "online",
        "database": db_status,
        "wazuh": wazuh_status,
        "windows_agent": windows_agent if wazuh_status == "connected" else "offline",
        "ubuntu_agent": ubuntu_agent if wazuh_status == "connected" else "offline",
        "ollama": ollama,
        "timestamp": datetime.now().isoformat(),
    }

    _health_cache["timestamp"] = now
    _health_cache["data"] = response

    return response