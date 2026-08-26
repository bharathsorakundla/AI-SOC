import logging
import re
import paramiko
import requests
from fastapi import APIRouter, HTTPException
import time
from backend.api.config import settings


router = APIRouter(tags=["Agents"])

logger = logging.getLogger("backend.api.agents")

_agent_cache = {
    "timestamp": 0,
    "data": None,
}

CACHE_SECONDS = 10


@router.get("")
async def get_agents():
    now = time.time()

    # --------------------------------------------------------------
    # Return cached data if still fresh
    # --------------------------------------------------------------
    if (
        _agent_cache["data"] is not None
        and now - _agent_cache["timestamp"] < CACHE_SECONDS
    ):
        logger.info("Returning cached agents")
        return _agent_cache["data"]

    """
    Returns Wazuh agent inventory and live connection status
    from the Wazuh Manager.
    """

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    agents = []

    try:
        logger.info("Fetching agents via SSH")

        ssh.connect(
            hostname=settings.SSH_HOST,
            port=settings.SSH_PORT,
            username=settings.SSH_USER,
            password=settings.SSH_PASS,
            timeout=5,
            banner_timeout=5,
            auth_timeout=5,
        )

        stdin, stdout, stderr = ssh.exec_command(
            "sudo /var/ossec/bin/agent_control -l"
        )

        output = stdout.read().decode(
            "utf-8",
            errors="ignore"
        )

        error = stderr.read().decode(
            "utf-8",
            errors="ignore"
        )

        if error.strip():
            logger.warning(error)

        # ----------------------------------------------------------
        # Parse Wazuh agent output
        # ----------------------------------------------------------

        for line in output.splitlines():

            line = line.strip()

            if not line.startswith("ID:"):
                continue

            try:
                id_match = re.search(
                    r"ID:\s*(\d+)",
                    line
                )

                name_match = re.search(
                    r"Name:\s*([^,]+)",
                    line
                )

                ip_match = re.search(
                    r"IP:\s*([^,]+)",
                    line
                )

                agent_id = (
                    id_match.group(1)
                    if id_match
                    else ""
                )

                agent_name = (
                    name_match.group(1).strip()
                    if name_match
                    else ""
                )

                agent_ip = (
                    ip_match.group(1).strip()
                    if ip_match
                    else ""
                )

                agent = {
                    "id": agent_id,
                    "name": agent_name,
                    "ip": agent_ip,
                    "cpu": 0,
                    "ram": 0,
                    "disk": 0,
                    "os": "Unknown",
                    "os_version": "Unknown",
                    "status": "unknown",
                }

                # --------------------------------------------------
                # Identify Wazuh Manager / SOC Server
                # --------------------------------------------------

                name_upper = agent_name.upper()

                if (
                    agent_id == "000"
                    or "SOC-SERVER" in name_upper
                    or "(SERVER)" in name_upper
                ):
                    agent["role"] = "server"
                    agent["os"] = "Ubuntu Server 24.04 LTS"
                    agent["os_version"] = "Ubuntu Server 24.04 LTS"

                # --------------------------------------------------
                # Windows endpoint
                # --------------------------------------------------

                elif "WINDOWS" in name_upper:
                    agent["role"] = "endpoint"
                    agent["os"] = "Windows 11"
                    agent["os_version"] = "Microsoft Windows 11"

                # --------------------------------------------------
                # Ubuntu endpoint
                # --------------------------------------------------

                elif "UBUNTU" in name_upper:
                    agent["role"] = "endpoint"
                    agent["os"] = "Ubuntu 24.04 LTS"
                    agent["os_version"] = "Ubuntu 24.04 LTS"

                else:
                    agent["role"] = "endpoint"

                # --------------------------------------------------
                # Determine live Wazuh connection status
                # --------------------------------------------------

                line_lower = line.lower()

                if "active" in line_lower:
                    agent["status"] = "online"

                elif "disconnected" in line_lower:
                    agent["status"] = "offline"

                elif "never connected" in line_lower:
                    agent["status"] = "never_connected"

                else:
                    agent["status"] = "unknown"

                agents.append(agent)

            except Exception as ex:
                logger.exception(
                    "Failed to parse Wazuh agent line: %s",
                    line
                )

        ssh.close()

        logger.info(
            "Found %d agents",
            len(agents)
        )

        # ----------------------------------------------------------
        # Cache result
        # ----------------------------------------------------------

        _agent_cache["timestamp"] = now
        _agent_cache["data"] = agents

        return agents

    except Exception as e:

        logger.exception(
            "Unable to retrieve Wazuh agents"
        )

        raise HTTPException(
            status_code=500,
            detail=f"Unable to retrieve agents: {str(e)}"
        )

    finally:

        try:
            ssh.close()
        except Exception:
            pass


@router.get("/telemetry")
async def get_windows_telemetry():

    try:
        response = requests.get(
            "http://127.0.0.1:9001/metrics",
            timeout=3
        )

        response.raise_for_status()

        return response.json()

    except Exception as e:

        raise HTTPException(
            status_code=500,
            detail=f"Telemetry service unavailable: {e}"
        )
