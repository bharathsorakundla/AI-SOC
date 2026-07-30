import time

import requests
import streamlit as st
import logging
from typing import List, Dict, Any, Optional

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("SOC-API")

class SOCAPI:
    """
    Consolidated Production API Client.
    Handles all V2 endpoints with resilient error mapping and parameter support.
    """
    def __init__(self):
        self.base_url = "http://127.0.0.1:8001/api/v1"
        self.timeout = 20

    @property
    def headers(self) -> Dict[str, str]:
        token = st.session_state.get("token")
        return {"Authorization": f"Bearer {token}"} if token else {}

    def _safe_json(self, res: Optional[requests.Response], default: Any) -> Any:
        if res and res.status_code == 200:
            try:
                return res.json()
            except ValueError:
                return default
        return default


    def _get(self, endpoint: str, params=None, stream=False):
        url = f"{self.base_url}/{endpoint.lstrip('/')}"

        start = time.perf_counter()

        try:
            res = requests.get(
                url,
                headers=self.headers,
                params=params,
                timeout=self.timeout,
                stream=stream
            )

            elapsed = time.perf_counter() - start

            logger.info(
                f"{endpoint} -> {elapsed:.3f}s"
            )

            if res.status_code == 401:
                st.session_state["authenticated"] = False
                st.rerun()

            return res

        except Exception as e:
            logger.error(e)
            return None
    #def _get(self, endpoint: str, params: Optional[Dict] = None, stream: bool = False):
        #url = f"{self.base_url}/{endpoint.lstrip('/')}"
        #try:
            #res = requests.get(url, headers=self.headers, params=params, timeout=self.timeout, stream=stream)
            #if res.status_code == 401:
                #st.session_state["authenticated"] = False
                #st.rerun()
            #return res
        #except Exception as e:
            #logger.error(f"Network error at {endpoint}: {e}")
            #return None

    def get_health(self):
        res = self._get("health")
        return self._safe_json(res, {"status": "offline", "database": "unknown"})

    def get_me(self):
        res = self._get("auth/me")
        return self._safe_json(res, {})

    def get_alerts(self, limit: int = 100):
        res = self._get("alerts", params={"limit": limit})
        return self._safe_json(res, [])

    def get_incidents(self, limit: int = 100):
        res = self._get("incidents", params={"limit": limit})
        return self._safe_json(res, [])

    def get_analysis(self):
        res = self._get("analysis")
        return self._safe_json(res, [])

    def get_ioc(self):
        res = self._get("ioc")
        return self._safe_json(res, [])
    def get_agents(self):
        """
        Fetch live Wazuh agents from the FastAPI backend.
        """
        res = self._get("agents")
        return self._safe_json(res, [])

    def get_iocs(self): 
        return self.get_ioc()
    def enrich_ip(self, ip: str):
        """
        Trigger IOC enrichment and store the result in SQLite.
        """
        try:
            url = f"{self.base_url}/ioc/enrich"

            response = requests.post(
                url,
                headers=self.headers,
                json={"ip": ip},
                timeout=30,
            )

            if response.status_code == 200:
                return response.json()

            logger.error(f"IOC Enrichment failed: {response.text}")
            return None

        except Exception as e:
            logger.error(f"IOC Enrichment Error: {e}")
            return None

    def get_reports(self):
        res = self._get("reports")
        return self._safe_json(res, [])

    def download_file(self, report_id: str, fmt: str):
        url = f"reports/download/{report_id}/{fmt}"
        res = self._get(url, stream=True)
        return res.content if res and res.status_code == 200 else None

    def download_report(self, report_id: str, fmt: str):
        return self.download_file(report_id, fmt)

    def chat_with_ai(self, incident_id: str, question: str, history: List[Dict[str, str]]) -> str:
        payload = {"incident_id": incident_id, "question": question, "history": history}
        try:
            url = f"{self.base_url}/analysis/chat"
            res = requests.post(url, headers=self.headers, json=payload, timeout=90)
            if res.status_code == 200:
                return res.json().get("response", "AI response empty.")
            return f"Error: Backend returned {res.status_code}"
        except:
            return "Connection failure with AI Core."
    def get_metrics(self):

        return {
            "hostname": "Unknown",
            "platform": "Unknown",
            "cpu": 0,
            "ram": 0,
            "disk": 0,
            "boot_time": "",
            "ip": "0.0.0.0"
    }