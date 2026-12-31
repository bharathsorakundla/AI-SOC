import logging
import os
import time
from typing import Any, Dict, List, Optional

import requests
import streamlit as st

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("SOC-API")

DEFAULT_BASE_URL = os.getenv(
    "AI_SOC_API_BASE_URL",
    "http://127.0.0.1:8001/api/v1",
)


@st.cache_data(ttl=20, show_spinner=False)
def _cached_get_json(
    base_url: str,
    endpoint: str,
    token: Optional[str],
    limit: Optional[int] = None,
):
    url = f"{base_url}/{endpoint.lstrip('/')}"
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    params = {"limit": limit} if limit is not None else None
    start = time.perf_counter()

    try:
        res = requests.get(url, headers=headers, params=params, timeout=15)
        elapsed = time.perf_counter() - start
        logger.info(f"{endpoint} (cached) -> {res.status_code} -> {elapsed:.3f}s")
        if res.status_code == 200:
            return res.json()
        if res.status_code == 401:
            return {"__unauthorized__": True}
    except requests.RequestException as e:
        logger.error(f"Network error at {endpoint}: {e}")

    return None


class SOCAPI:
    """Production API client for the AI-SOC backend."""

    def __init__(self, base_url: Optional[str] = None):
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.timeout = 20

    @property
    def headers(self) -> Dict[str, str]:
        token = st.session_state.get("token")
        return {"Authorization": f"Bearer {token}"} if token else {}

    def _safe_json(self, res: Optional[requests.Response], default: Any) -> Any:
        if res is not None and res.status_code == 200:
            try:
                return res.json()
            except ValueError:
                logger.error("Invalid JSON response from backend.")
        return default

    def _handle_unauthorized(self) -> None:
        st.session_state["authenticated"] = False
        st.session_state.pop("token", None)

    def _get(
        self,
        endpoint: str,
        params: Optional[Dict] = None,
        stream: bool = False,
    ):
        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        start = time.perf_counter()
        try:
            res = requests.get(
                url,
                headers=self.headers,
                params=params,
                timeout=self.timeout,
                stream=stream,
            )
            elapsed = time.perf_counter() - start
            logger.info(f"{endpoint} -> {res.status_code} -> {elapsed:.3f}s")
            if res.status_code == 401:
                self._handle_unauthorized()
            return res
        except requests.RequestException as e:
            logger.error(f"Network error at {endpoint}: {e}")
            return None

    def _post(self, endpoint: str, payload: Dict[str, Any], timeout: int = 30):
        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        start = time.perf_counter()
        try:
            res = requests.post(
                url,
                headers=self.headers,
                json=payload,
                timeout=timeout,
            )
            elapsed = time.perf_counter() - start
            logger.info(f"{endpoint} -> {res.status_code} -> {elapsed:.3f}s")
            if res.status_code == 401:
                self._handle_unauthorized()
            return res
        except requests.RequestException as e:
            logger.error(f"POST error at {endpoint}: {e}")
            return None

    def _get_cached(self, endpoint: str, default: Any, limit: Optional[int] = None):
        token = st.session_state.get("token")
        data = _cached_get_json(self.base_url, endpoint, token, limit)
        if isinstance(data, dict) and data.get("__unauthorized__"):
            self._handle_unauthorized()
            return default
        return data if data is not None else default

    def get_health(self):
        return self._get_cached("health", {})

    def get_me(self):
        res = self._get("auth/me")
        return self._safe_json(res, {})

    def get_metrics(self):
        return self._get_cached("metrics", {})

    def get_alerts(self, limit: int = 100):
        return self._get_cached("alerts", [], limit=limit)

    def get_incidents(self, limit: int = 100):
        return self._get_cached("incidents", [], limit=limit)

    def get_analysis(self):
        return self._get_cached("analysis", [])

    def get_ioc(self):
        return self._get_cached("ioc", [])

    def get_iocs(self):
        return self.get_ioc()

    def enrich_ip(self, ip: str):
        response = self._post("ioc/enrich", {"ip": ip}, timeout=30)
        if response is not None and response.status_code == 200:
            _cached_get_json.clear()
            return self._safe_json(response, {})
        if response is not None:
            logger.error(f"IOC enrichment failed: {response.status_code} - {response.text}")
        return None

    def get_agents(self):
        return self._get_cached("agents", [])

    def get_reports(self):
        return self._get_cached("reports", [])

    def download_file(self, report_id: str, fmt: str):
        res = self._get(f"reports/download/{report_id}/{fmt}", stream=True)
        if res is not None and res.status_code == 200:
            return res.content
        return None

    def download_report(self, report_id: str, fmt: str):
        return self.download_file(report_id, fmt)

    def chat_with_ai(
        self,
        incident_id: str,
        question: str,
        history: List[Dict[str, str]],
    ) -> str:
        payload = {
            "incident_id": incident_id,
            "question": question,
            "history": history,
        }
        response = self._post("analysis/chat", payload, timeout=90)
        if response is not None and response.status_code == 200:
            data = self._safe_json(response, {})
            return data.get("response", "")
        if response is not None:
            logger.error(f"AI request failed: {response.status_code} - {response.text}")
        return "Connection failure with AI Core."