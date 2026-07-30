import logging
import re
import paramiko
import requests
from fastapi import APIRouter, HTTPException
import time
from v2.api.config import settings

router = APIRouter(tags=["Agents"])
logger = logging.getLogger("v2.api.agents")
_agent_cache = {
    "timestamp": 0,
    "data": None,
}

CACHE_SECONDS = 10

@router.get("")
async def get_agents():
    now = time.time()

    if (
        _agent_cache["data"] is not None
        and now - _agent_cache["timestamp"] < CACHE_SECONDS
    ):
        logger.info("Returning cached agents")
        return _agent_cache["data"]
    """
    Returns live Wazuh agent status from the Wazuh Manager.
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

        output = stdout.read().decode("utf-8", errors="ignore")
        error = stderr.read().decode("utf-8", errors="ignore")

        if error.strip():
            logger.warning(error)

        ssh.close()

        # Parse output
        for line in output.splitlines():

            line = line.strip()

            if not line.startswith("ID:"):
                continue

            try:
                id_match = re.search(r"ID:\s*(\d+)", line)
                name_match = re.search(r"Name:\s*([^,]+)", line)
                ip_match = re.search(r"IP:\s*([^,]+)", line)

                agent = {
                    "id": id_match.group(1) if id_match else "",
                    "name": name_match.group(1).strip() if name_match else "",
                    "ip": ip_match.group(1).strip() if ip_match else "",
                    "cpu": 0,
                    "ram": 0,
                    "disk": 0,
                    "os": "Unknown",
                    "os_version": "Unknown",
                }

                # Detect operating system from agent name
                name = agent["name"].upper()

                if "WINDOWS" in name:
                    agent["os"] = "Windows 11"
                    agent["os_version"] = "Microsoft Windows 11"

                elif "UBUNTU" in name:
                    agent["os"] = "Ubuntu 24.04 LTS"
                    agent["os_version"] = "Ubuntu 24.04 LTS"

                elif "SOC-SERVER" in name or "(SERVER)" in name:
                    agent["os"] = "Ubuntu Server 24.04 LTS"
                    agent["os_version"] = "Ubuntu Server 24.04 LTS"

                if "Active" in line:
                    agent["status"] = "online"
                elif "Disconnected" in line:
                    agent["status"] = "offline"
                elif "Never connected" in line:
                    agent["status"] = "never_connected"
                else:
                    agent["status"] = "unknown"

                agents.append(agent)

            except Exception as ex:
                logger.exception(ex)

        logger.info(f"Found {len(agents)} agents")

        _agent_cache["timestamp"] = now
        _agent_cache["data"] = agents
        return agents

    except Exception as e:
        logger.exception(e)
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