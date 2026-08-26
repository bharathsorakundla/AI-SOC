import logging
import re
import time

import paramiko
import requests
from fastapi import APIRouter, HTTPException

from backend.api.config import settings


router = APIRouter(tags=["Agents"])

logger = logging.getLogger("backend.api.agents")

# -------------------------------------------------------------------------
# Agent cache
# -------------------------------------------------------------------------

_agent_cache = {
    "timestamp": 0.0,
    "data": None,
}

CACHE_SECONDS = 10

SSH_TIMEOUT = 3


# -------------------------------------------------------------------------
# GET AGENTS
# -------------------------------------------------------------------------

@router.get("")
async def get_agents():
    """
    Return Wazuh agent inventory and live connection status.

    Agent inventory is cached briefly because obtaining it requires
    an SSH connection to the Wazuh Manager.
    """

    now = time.time()

    # ---------------------------------------------------------------------
    # CACHE
    # ---------------------------------------------------------------------

    if (
        _agent_cache["data"] is not None
        and now - _agent_cache["timestamp"] < CACHE_SECONDS
    ):
        logger.debug("Returning cached agent inventory")
        return _agent_cache["data"]

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    agents = []

    try:
        logger.info("Fetching agents via SSH")

        # -----------------------------------------------------------------
        # SSH CONNECTION
        # -----------------------------------------------------------------

        ssh.connect(
            hostname=settings.SSH_HOST,
            port=settings.SSH_PORT,
            username=settings.SSH_USER,
            password=settings.SSH_PASS,
            timeout=SSH_TIMEOUT,
            banner_timeout=SSH_TIMEOUT,
            auth_timeout=SSH_TIMEOUT,
        )

        # -----------------------------------------------------------------
        # WAZUH AGENT LIST
        #
        # -S allows sudo to receive the password from stdin.
        # -p '' removes the sudo password prompt from stdout.
        # -----------------------------------------------------------------

        stdin, stdout, stderr = ssh.exec_command(
            "sudo -S -p '' /var/ossec/bin/agent_control -l"
        )

        stdout.channel.settimeout(SSH_TIMEOUT)
        stderr.channel.settimeout(SSH_TIMEOUT)

        # Send sudo password
        stdin.write(settings.SSH_PASS + "\n")
        stdin.flush()

        # -----------------------------------------------------------------
        # READ OUTPUT
        # -----------------------------------------------------------------

        try:
            output = stdout.read().decode(
                "utf-8",
                errors="ignore",
            )
        except Exception as exc:
            logger.warning(
                "Wazuh agent command timed out: %s",
                exc,
            )
            output = ""

        try:
            error = stderr.read().decode(
                "utf-8",
                errors="ignore",
            )
        except Exception:
            error = ""

        if error.strip():
            logger.warning(
                "Wazuh agent command stderr: %s",
                error.strip(),
            )

        # -----------------------------------------------------------------
        # PARSE AGENTS
        # -----------------------------------------------------------------

        for line in output.splitlines():

            line = line.strip()

            if not line.startswith("ID:"):
                continue

            try:
                id_match = re.search(
                    r"ID:\s*(\d+)",
                    line,
                )

                name_match = re.search(
                    r"Name:\s*([^,]+)",
                    line,
                )

                ip_match = re.search(
                    r"IP:\s*([^,]+)",
                    line,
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

                # ---------------------------------------------------------
                # SERVER
                # ---------------------------------------------------------

                name_upper = agent_name.upper()

                if (
                    agent_id == "000"
                    or "SOC-SERVER" in name_upper
                    or "(SERVER)" in name_upper
                ):
                    agent["role"] = "server"
                    agent["os"] = "Ubuntu Server 24.04 LTS"
                    agent["os_version"] = "Ubuntu Server 24.04 LTS"

                # ---------------------------------------------------------
                # WINDOWS
                # ---------------------------------------------------------

                elif "WINDOWS" in name_upper:
                    agent["role"] = "endpoint"
                    agent["os"] = "Windows 11"
                    agent["os_version"] = "Microsoft Windows 11"

                # ---------------------------------------------------------
                # UBUNTU
                # ---------------------------------------------------------

                elif "UBUNTU" in name_upper:
                    agent["role"] = "endpoint"
                    agent["os"] = "Ubuntu 24.04 LTS"
                    agent["os_version"] = "Ubuntu 24.04 LTS"

                # ---------------------------------------------------------
                # OTHER
                # ---------------------------------------------------------

                else:
                    agent["role"] = "endpoint"

                # ---------------------------------------------------------
                # STATUS
                # ---------------------------------------------------------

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

            except Exception:
                logger.exception(
                    "Failed to parse Wazuh agent line: %s",
                    line,
                )

        logger.info(
            "Found %d agents",
            len(agents),
        )

        # -----------------------------------------------------------------
        # UPDATE CACHE
        # -----------------------------------------------------------------

        _agent_cache["timestamp"] = time.time()
        _agent_cache["data"] = agents

        return agents

    except Exception as exc:

        logger.exception(
            "Unable to retrieve Wazuh agents",
        )

        raise HTTPException(
            status_code=500,
            detail=f"Unable to retrieve agents: {exc}",
        )

    finally:

        try:
            ssh.close()
        except Exception:
            pass


# -------------------------------------------------------------------------
# WINDOWS TELEMETRY
# -------------------------------------------------------------------------

@router.get("/telemetry")
async def get_windows_telemetry():
    """
    Retrieve Windows telemetry from the local telemetry service.
    """

    try:
        response = requests.get(
            "http://127.0.0.1:9001/metrics",
            timeout=3,
        )

        response.raise_for_status()

        return response.json()

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=f"Telemetry service unavailable: {exc}",
        )