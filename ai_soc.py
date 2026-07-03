#!/usr/bin/env python3
"""
AI-SOC Version 1.0: AI-Powered SOC Alert Analysis.

A production-grade automation framework that interfaces Wazuh SIEM alerts 
with local Large Language Models (Ollama) to facilitate rapid threat analysis.

Metadata:
    Author:     S. Bharath
    Version:    1.0
    License:    MIT
    GitHub:     https://github.com/bharathxsec/AI-SOC
    Python:     3.11+
    Tested On:  Ubuntu 24.04 LTS, Windows 11, Wazuh 4.x, Ollama
"""

import os
import re
import sys
import json
import time
import logging
import argparse
from datetime import datetime
from typing import List, Dict, Any, Optional

import paramiko
import requests
from dotenv import load_dotenv
from requests.exceptions import RequestException, Timeout as RequestTimeout
from paramiko.ssh_exception import AuthenticationException, SSHException

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.logging import RichHandler

# --- Configuration & Constants ---
load_dotenv()

# Operational Constants
MAX_LOG_LENGTH = 2000
SSH_TIMEOUT = 30
OLLAMA_TIMEOUT = 180
REPORT_DIRECTORY = "reports"
WAZUH_ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"

# Severity Color Mapping
SEVERITY_COLORS = {
    "LOW": "green",        # 0-3
    "MEDIUM": "blue",      # 4-6
    "HIGH": "yellow",      # 7-9
    "ORANGE": "orange3",   # 10-12
    "CRITICAL": "red"      # 13-15
}

# Logger Setup
logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    datefmt="[%X]",
    handlers=[RichHandler(rich_tracebacks=True), logging.FileHandler("ai_soc.log")]
)
logger = logging.getLogger("AI-SOC")
console = Console()


class AISOCEngine:
    """Core logic for alert retrieval, structured parsing, and LLM orchestration."""

    def __init__(self):
        """Initializes the engine and validates required environment configurations."""
        self.config = self._validate_config()
        self.execution_start = time.time()
        self.stats = {
            "processed": 0,
            "highest_severity": 0,
            "mitre_techniques": 0,
            "ioc_count": 0
        }

    def _validate_config(self) -> Dict[str, Any]:
        """Validates environment variables for connectivity and LLM parameters.

        Returns:
            Dict: Validated configuration key-value pairs.
        """
        required = ["SSH_HOST", "SSH_USER", "SSH_PASS", "OLLAMA_URL", "OLLAMA_MODEL"]
        config = {key: os.getenv(key) for key in required}
        
        raw_port = os.getenv("SSH_PORT", "22")
        try:
            config["SSH_PORT"] = int(raw_port)
        except ValueError:
            console.print(f"[bold red]Configuration Error:[/bold red] Invalid SSH_PORT '{raw_port}'.")
            sys.exit(1)

        missing = [k for k, v in config.items() if v is None]
        if missing:
            console.print(f"[bold red]Configuration Error:[/bold red] Missing: {', '.join(missing)}")
            sys.exit(1)
        
        return config

    def connect_wazuh(self) -> Optional[paramiko.SSHClient]:
        """Establishes an SSH connection to the remote Wazuh Manager.

        Returns:
            Optional[paramiko.SSHClient]: An active SSH client session or None.
        """
        logger.info("Connecting to Wazuh")
        try:
            client = paramiko.SSHClient()
            # Security Note: AutoAddPolicy() is used for lab purposes.
            # Production environments should implement RejectPolicy() with known_hosts.
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            client.connect(
                hostname=self.config["SSH_HOST"],
                port=self.config["SSH_PORT"],
                username=self.config["SSH_USER"],
                password=self.config["SSH_PASS"],
                timeout=SSH_TIMEOUT
            )
            return client
        except AuthenticationException:
            logger.error("SSH Authentication failed. Check credentials.")
        except (SSHException, OSError) as e:
            logger.error(f"SSH Connection error: {str(e)}")
        return None

    def _get_severity_color(self, level: int) -> str:
        """Determines the Rich UI color based on Wazuh severity levels."""
        if 0 <= level <= 3: return SEVERITY_COLORS["LOW"]
        if 4 <= level <= 6: return SEVERITY_COLORS["MEDIUM"]
        if 7 <= level <= 9: return SEVERITY_COLORS["HIGH"]
        if 10 <= level <= 12: return SEVERITY_COLORS["ORANGE"]
        return SEVERITY_COLORS["CRITICAL"]

    def extract_iocs(self, alert: Dict[str, Any]) -> Dict[str, List[str]]:
        """Categorically extracts Indicators of Compromise from alert metadata."""
        data = alert.get("data", {})
        iocs = {"ips": set(), "users": set(), "hashes": set(), "files": set()}

        for field in ["srcip", "dstip"]:
            if val := data.get(field): iocs["ips"].add(str(val))
        for field in ["srcuser", "dstuser"]:
            if val := data.get(field): iocs["users"].add(str(val))
        for field in ["md5", "sha1", "sha256"]:
            if val := data.get(field): iocs["hashes"].add(str(val))
        for field in ["filename", "process"]:
            if val := data.get(field): iocs["files"].add(str(val))

        log = alert.get("full_log", "")
        if log:
            iocs["ips"].update(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", log))
            iocs["hashes"].update(re.findall(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b", log, re.I))

        self.stats["ioc_count"] += sum(len(v) for v in iocs.values())
        return {k: list(v) for k, v in iocs.items()}

    def get_alerts(self, ssh: paramiko.SSHClient, count: int) -> List[Dict[str, Any]]:
        """Fetches and parses alerts from the remote Wazuh manager."""
        logger.info("Fetching Alerts")
        cmd = f"tail -n {count * 25} {WAZUH_ALERTS_PATH}"
        try:
            _, stdout, _ = ssh.exec_command(cmd)
            raw_lines = stdout.readlines()
            
            logger.info("Parsing Alerts")
            parsed = []
            for line in raw_lines:
                try:
                    data = json.loads(line.strip())
                    rule = data.get("rule", {})
                    level = int(rule.get("level", 0))

                    if level > self.stats["highest_severity"]:
                        self.stats["highest_severity"] = level

                    mitre_data = rule.get("mitre", {})
                    mitre_tech = mitre_data.get("technique", [])
                    
                    self.stats["mitre_techniques"] += len(mitre_tech)

                    parsed.append({
                        "id": data.get("id", "N/A"),
                        "timestamp": data.get("timestamp", "N/A"),
                        "description": rule.get("description", "Unknown"),
                        "level": level,
                        "agent": data.get("agent", {}).get("name", "Manager"),
                        "mitre_ids": mitre_data.get("id", []),
                        "mitre_techniques": mitre_tech,
                        "mitre_tactics": mitre_data.get("tactic", []),
                        "iocs": self.extract_iocs(data),
                        "full_log": data.get("full_log", "No log")[:MAX_LOG_LENGTH]
                    })
                except (json.JSONDecodeError, ValueError):
                    continue
            
            # Priority Sorting: High Severity First
            final_list = sorted(parsed, key=lambda x: x["level"], reverse=True)[:count]
            self.stats["processed"] = len(final_list)
            return final_list
        except SSHException as e:
            logger.error(f"Alert retrieval failed: {str(e)}")
            return []

    def analyze_alerts(self, alerts: List[Dict[str, Any]]) -> Optional[str]:
        """Sends alert context to Ollama and streams the AI analysis live.
        
        Incorporates strict rules for distinguishing administrative actions from attacks.
        """
        logger.info("Generating Prompt")
        context_data = ""
        for i, a in enumerate(alerts, 1):
            context_data += (
                f"\n[ALERT #{i}]\n"
                f"Description: {a['description']} (Level: {a['level']})\n"
                f"MITRE IDs: {a['mitre_ids']}\n"
                f"MITRE Tactics: {a['mitre_tactics']}\n"
                f"Agent: {a['agent']}\n"
                f"Evidence: {a['full_log']}\n"
            )

        prompt = f"""
        You are a Senior SOC Analyst. Analyze the following Wazuh alerts.

        {context_data}

        STRICT ANALYSIS RULES:
        1. DO NOT assume an attack. 
        2. Routine tasks (APT updates, package installation, dpkg, sudo commands, admin SSH logins, 
           and service restarts) are NORMAL/BENIGN unless malicious evidence exists.
        3. Escalation Criteria: Only classify as 'Suspicious' or 'Malicious' if evidence includes:
           - Failed authentication/Brute-force
           - Persistence mechanisms or Malware signatures
           - Privilege escalation abuse
           - Suspicious external IPs or Malicious hashes
        4. If alerts describe routine administration: Verdict = Benign, Severity = Low.
        If the alert is:    
        - New user created
        - User modified
        - Group added

        Do NOT classify it as Suspicious unless additional malicious evidence exists.

        Default Verdict:
        Benign (Administrative action - verification recommended)
        
        REPORT FORMAT:
        # Executive Summary
        # Severity
        # MITRE ATT&CK
        # Indicators of Compromise
        # Investigation
        # Remediation
        # Verdict
        """

        logger.info("Calling Ollama (Streaming Analysis)")
        try:
            response = requests.post(
                f"{self.config['OLLAMA_URL']}/api/generate",
                json={
                    "model": self.config["OLLAMA_MODEL"],
                    "prompt": prompt,
                    "stream": True
                },
                stream=True,
                timeout=OLLAMA_TIMEOUT
            )
            response.raise_for_status()

            analysis = ""
            console.print()
            console.rule("[bold cyan]AI Analysis[/bold cyan]")

            for line in response.iter_lines():
                if line:
                    chunk = json.loads(line.decode("utf-8"))
                    text = chunk.get("response", "")
                    print(text, end="", flush=True)
                    analysis += text

            print("\n")
            return analysis.strip()

        except (RequestException, RequestTimeout) as e:
            logger.error(f"AI Analysis communication error: {str(e)}")
            return None

    def save_reports(self, analysis: str, raw_data: List[Dict[str, Any]]) -> str:
        """Saves generated findings to Markdown and JSON formats."""
        logger.info("Saving Reports")
        if not os.path.exists(REPORT_DIRECTORY):
            os.makedirs(REPORT_DIRECTORY)

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        md_path = os.path.join(REPORT_DIRECTORY, f"soc_report_{ts}.md")
        json_path = os.path.join(REPORT_DIRECTORY, f"raw_alerts_{ts}.json")
        exec_time = f"{time.time() - self.execution_start:.2f}s"

        header = (
            f"# AI-SOC Analysis Report\n"
            f"- **AI-SOC Version:** 1.0\n"
            f"- **Generation Time:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"- **Wazuh Host:** {self.config['SSH_HOST']}\n"
            f"- **Ollama Model:** {self.config['OLLAMA_MODEL']}\n"
            f"- **Alerts Analyzed:** {len(raw_data)}\n"
            f"- **Highest Severity:** {self.stats['highest_severity']}\n"
            f"- **Execution Time:** {exec_time}\n\n---\n\n"
        )

        with open(md_path, "w", encoding="utf-8") as f:
            f.write(header + analysis)

        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(raw_data, f, indent=4, ensure_ascii=False)

        return md_path

    def display_ui(self, alerts: List[Dict[str, Any]]):
        """Renders the alert data in a professional console table."""
        table = Table(title="Prioritized Security Alerts", expand=True)
        table.add_column("Level", justify="center", style="bold")
        table.add_column("Description", ratio=3)
        table.add_column("Agent", justify="center")
        table.add_column("MITRE ID", style="cyan")

        for a in alerts:
            color = self._get_severity_color(a['level'])
            table.add_row(
                f"[{color}]{a['level']}[/{color}]",
                a['description'],
                a['agent'],
                ", ".join(a['mitre_ids']) if a['mitre_ids'] else "None"
            )
        console.print(table)


def main():
    """Main execution sequence."""
    parser = argparse.ArgumentParser(description="AI-SOC v1.0")
    parser.add_argument("--count", type=int, default=10, help="Number of severe alerts to process")
    args = parser.parse_args()

    console.print(Panel(
        "[bold cyan]AI-SOC v1.0[/bold cyan]\n"
        "[dim]AI-Powered Wazuh Alert Analysis using Ollama[/dim]",
        expand=False, border_style="blue", padding=(1, 5)
    ))

    engine = AISOCEngine()
    ssh = engine.connect_wazuh()

    if not ssh:
        sys.exit(1)

    try:
        alerts = engine.get_alerts(ssh, args.count)
        if not alerts:
            logger.warning("No alerts found in data stream.")
            return

        engine.display_ui(alerts)
        analysis = engine.analyze_alerts(alerts)
        
        if analysis:
            report_path = engine.save_reports(analysis, alerts)
            
            stats_table = Table.grid(padding=1)
            stats_table.add_column(style="bold green")
            stats_table.add_column()
            stats_table.add_row("Total Alerts Processed:", str(engine.stats['processed']))
            stats_table.add_row("Highest Severity:", f"[red]{engine.stats['highest_severity']}[/red]")
            stats_table.add_row("Total IOCs Extracted:", str(engine.stats['ioc_count']))
            stats_table.add_row("Execution Time:", f"{time.time() - engine.execution_start:.2f}s")
            stats_table.add_row("Report Location:", f"[cyan]{report_path}[/cyan]")
            console.print(Panel(stats_table, title="Execution Summary", border_style="green"))
            logger.info("Completed Successfully")
        else:
            logger.error("Analysis aborted due to AI response error.")

    except KeyboardInterrupt:
        logger.warning("Execution interrupted.")
    except Exception as e:
        logger.error(f"Fatal error: {str(e)}")
    finally:
        ssh.close()


if __name__ == "__main__":
    main()