import time
import requests
import streamlit as st
import logging
from typing import List, Dict, Any, Optional


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("SOC-API")


# =============================================================================
# CACHED IOC REQUEST
# =============================================================================

@st.cache_data(ttl=10, show_spinner=False)
def _cached_ioc_request(
    base_url: str,
    token: Optional[str],
):
    """
    Short-lived cache for IOC data.

    IOC data is read-only from the dashboard perspective and does not need
    to be requested from FastAPI on every Streamlit rerun.

    Cache lifetime:
        10 seconds
    """

    url = f"{base_url}/ioc"

    headers = (
        {"Authorization": f"Bearer {token}"}
        if token
        else {}
    )

    start = time.perf_counter()

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=10,
        )

        elapsed = time.perf_counter() - start

        logger.info(
            f"ioc -> {response.status_code} -> {elapsed:.3f}s"
        )

        if response.status_code == 200:

            try:
                return response.json()

            except ValueError:
                logger.error(
                    "Invalid JSON response from backend for IOC endpoint."
                )
                return []

        if response.status_code == 401:
            logger.warning(
                "IOC request returned 401 Unauthorized."
            )

        else:
            logger.error(
                f"IOC request failed: "
                f"{response.status_code} - {response.text}"
            )

    except requests.RequestException as e:

        logger.error(
            f"Network error at ioc: {e}"
        )

    return []


# =============================================================================
# API CLIENT
# =============================================================================

class SOCAPI:
    """
    Production API client for the AI-SOC backend.

    All operational data is retrieved from FastAPI/database endpoints.
    """

    def __init__(self):

        self.base_url = (
            "http://192.168.56.1:8001/api/v1"
        )

        self.timeout = 20

    # -------------------------------------------------------------------------
    # AUTHORIZATION HEADERS
    # -------------------------------------------------------------------------

    @property
    def headers(self) -> Dict[str, str]:

        token = st.session_state.get("token")

        return (
            {"Authorization": f"Bearer {token}"}
            if token
            else {}
        )

    # -------------------------------------------------------------------------
    # SAFE JSON
    # -------------------------------------------------------------------------

    def _safe_json(
        self,
        res: Optional[requests.Response],
        default: Any,
    ) -> Any:

        if (
            res is not None
            and res.status_code == 200
        ):

            try:
                return res.json()

            except ValueError:

                logger.error(
                    "Invalid JSON response from backend."
                )

        return default

    # -------------------------------------------------------------------------
    # GET REQUEST
    # -------------------------------------------------------------------------

    def _get(
        self,
        endpoint: str,
        params: Optional[Dict] = None,
        stream: bool = False,
    ):

        url = (
            f"{self.base_url}/"
            f"{endpoint.lstrip('/')}"
        )

        start = time.perf_counter()

        try:

            res = requests.get(
                url,
                headers=self.headers,
                params=params,
                timeout=self.timeout,
                stream=stream,
            )

            elapsed = (
                time.perf_counter()
                - start
            )

            logger.info(
                f"{endpoint} -> "
                f"{res.status_code} -> "
                f"{elapsed:.3f}s"
            )

            # -------------------------------------------------------------
            # AUTHENTICATION FAILURE
            # -------------------------------------------------------------

            if res.status_code == 401:

                st.session_state[
                    "authenticated"
                ] = False

                st.rerun()

            return res

        except requests.RequestException as e:

            logger.error(
                f"Network error at "
                f"{endpoint}: {e}"
            )

            return None

    # -------------------------------------------------------------------------
    # POST REQUEST
    # -------------------------------------------------------------------------

    def _post(
        self,
        endpoint: str,
        payload: Dict[str, Any],
        timeout: int = 30,
    ):

        url = (
            f"{self.base_url}/"
            f"{endpoint.lstrip('/')}"
        )

        start = time.perf_counter()

        try:

            res = requests.post(
                url,
                headers=self.headers,
                json=payload,
                timeout=timeout,
            )

            elapsed = (
                time.perf_counter()
                - start
            )

            logger.info(
                f"{endpoint} -> "
                f"{res.status_code} -> "
                f"{elapsed:.3f}s"
            )

            # -------------------------------------------------------------
            # AUTHENTICATION FAILURE
            # -------------------------------------------------------------

            if res.status_code == 401:

                st.session_state[
                    "authenticated"
                ] = False

                st.rerun()

            return res

        except requests.RequestException as e:

            logger.error(
                f"POST error at "
                f"{endpoint}: {e}"
            )

            return None

    # =========================================================================
    # SYSTEM / AUTH
    # =========================================================================

    def get_health(self):

        res = self._get(
            "health"
        )

        return self._safe_json(
            res,
            {},
        )

    def get_me(self):

        res = self._get(
            "auth/me"
        )

        return self._safe_json(
            res,
            {},
        )

    def get_metrics(self):

        res = self._get(
            "metrics"
        )

        return self._safe_json(
            res,
            {},
        )

    # =========================================================================
    # SECURITY ALERTS
    # =========================================================================

    def get_alerts(
        self,
        limit: int = 100,
    ):

        res = self._get(
            "alerts",
            params={
                "limit": limit
            },
        )

        return self._safe_json(
            res,
            [],
        )

    # =========================================================================
    # INCIDENTS
    # =========================================================================

    def get_incidents(
        self,
        limit: int = 100,
    ):

        res = self._get(
            "incidents",
            params={
                "limit": limit
            },
        )

        return self._safe_json(
            res,
            [],
        )

    # =========================================================================
    # AI ANALYSIS
    # =========================================================================

    def get_analysis(self):

        res = self._get(
            "analysis"
        )

        return self._safe_json(
            res,
            [],
        )

    # =========================================================================
    # IOC
    # =========================================================================

    def get_ioc(self):

        token = st.session_state.get(
            "token"
        )

        return _cached_ioc_request(
            self.base_url,
            token,
        )

    def get_iocs(self):

        return self.get_ioc()

    # -------------------------------------------------------------------------
    # IOC ENRICHMENT
    # -------------------------------------------------------------------------

    def enrich_ip(
        self,
        ip: str,
    ):

        response = self._post(
            "ioc/enrich",
            {
                "ip": ip
            },
            timeout=30,
        )

        if (
            response is not None
            and response.status_code == 200
        ):

            # IOC data may have changed after enrichment.
            # Clear the short-lived IOC cache so the next read gets fresh data.
            _cached_ioc_request.clear()

            return self._safe_json(
                response,
                {},
            )

        if response is not None:

            logger.error(
                f"IOC enrichment failed: "
                f"{response.status_code} - "
                f"{response.text}"
            )

        return None

    # =========================================================================
    # AGENTS
    # =========================================================================

    def get_agents(self):

        res = self._get(
            "agents"
        )

        return self._safe_json(
            res,
            [],
        )

    # =========================================================================
    # REPORTS
    # =========================================================================

    def get_reports(self):

        res = self._get(
            "reports"
        )

        return self._safe_json(
            res,
            [],
        )

    def download_file(
        self,
        report_id: str,
        fmt: str,
    ):

        url = (
            f"reports/download/"
            f"{report_id}/"
            f"{fmt}"
        )

        res = self._get(
            url,
            stream=True,
        )

        if (
            res is not None
            and res.status_code == 200
        ):

            return res.content

        return None

    def download_report(
        self,
        report_id: str,
        fmt: str,
    ):

        return self.download_file(
            report_id,
            fmt,
        )

    # =========================================================================
    # AI COPILOT
    # =========================================================================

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

        response = self._post(
            "analysis/chat",
            payload,
            timeout=90,
        )

        if (
            response is not None
            and response.status_code == 200
        ):

            data = self._safe_json(
                response,
                {},
            )

            return data.get(
                "response",
                "",
            )

        if response is not None:

            logger.error(
                f"AI request failed: "
                f"{response.status_code} - "
                f"{response.text}"
            )

        return (
            "Connection failure "
            "with AI Core."
        )