import os
import sys
import time
import json
import logging
import signal
import requests
from collections import deque
from typing import List, Dict, Any, Tuple

# ==========================================================
# LOGGING (Moved up to capture config warnings)
# ==========================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("WazuhCollector")

# ==========================================================
# CONFIGURATION
# ==========================================================
CONFIG_FILE = os.getenv("COLLECTOR_CONFIG", "collector_config.json")
config_data = {}
if os.path.exists(CONFIG_FILE):
    try:
        with open(CONFIG_FILE, "r") as f:
            config_data = json.load(f)
    except Exception as e:
        logger.warning(f"Failed to load {CONFIG_FILE}: {e}") # Replaced print()

def get_config(key: str, env_key: str, default: Any, cast_type: type) -> Any:
    return cast_type(config_data.get(key, os.getenv(env_key, default)))

# ... rest of the configuration variables ...

WAZUH_ALERTS_FILE = get_config("alerts_file", "WAZUH_ALERTS_FILE", "/var/ossec/logs/alerts/alerts.json", str)
COLLECTOR_BOOKMARK_FILE = get_config("bookmark_file", "COLLECTOR_BOOKMARK_FILE", "collector_bookmark.json", str)
STATUS_FILE = get_config("status_file", "COLLECTOR_STATUS_FILE", "collector_status.json", str)
DLQ_DIR = get_config("dlq_dir", "COLLECTOR_DLQ_DIR", "dlq", str)

SOC_API_ENDPOINT = get_config("api_endpoint", "SOC_API_ENDPOINT", "http://127.0.0.1:8000/api/v1/alerts/process", str)
COLLECTOR_BATCH_SIZE = get_config("batch_size", "COLLECTOR_BATCH_SIZE", 50, int)
COLLECTOR_FLUSH_INTERVAL = get_config("flush_interval", "COLLECTOR_FLUSH_INTERVAL", 3.0, float)
MIN_ALERT_LEVEL = get_config("min_alert_level", "COLLECTOR_MIN_LEVEL", 5, int)
MAX_RETRIES = get_config("max_retries", "COLLECTOR_MAX_RETRIES", 5, int)

# ==========================================================
# LOGGING
# ==========================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("WazuhCollector")


class WazuhCollectorService:
    """
    Enterprise log tailing service for AI-SOC.
    Features: bookmarking, rotation detection, batching, persistent deduplication, 
    level filtering, DLQ, and health statistics.
    """

    def __init__(self) -> None:
        self.alerts_file: str = WAZUH_ALERTS_FILE
        self.bookmark_file: str = COLLECTOR_BOOKMARK_FILE
        self.status_file: str = STATUS_FILE
        self.api_endpoint: str = SOC_API_ENDPOINT
        self.batch_size: int = COLLECTOR_BATCH_SIZE
        self.flush_interval: float = COLLECTOR_FLUSH_INTERVAL
        self.min_level: int = MIN_ALERT_LEVEL
        
        # Buffer and state
        self.buffer: List[Dict[str, Any]] = []
        self.seen_ids: deque = deque(maxlen=5000)
        
        # Timers
        self.last_flush_time: float = time.time()
        self.last_bookmark_time: float = time.time()
        self.last_stats_time: float = time.time()
        self.start_time: float = time.time()

        # File tracking
        self.current_offset: int = 0
        self.current_inode: int = 0
        self.running: bool = True
        
        # Statistics
        self.stats = {
            "alerts_read": 0,
            "alerts_skipped_low_level": 0,
            "alerts_skipped_duplicate": 0,
            "alerts_sent": 0,
            "batches_sent": 0,
            "api_failures": 0,
            "dlq_events": 0,
            "rotation_count": 0
        }

        os.makedirs(DLQ_DIR, exist_ok=True)

        signal.signal(signal.SIGINT, self._handle_shutdown)
        signal.signal(signal.SIGTERM, self._handle_shutdown)

    def _handle_shutdown(self, signum: int, frame: Any) -> None:
        logger.info(f"Shutdown signal ({signum}) received. Initiating graceful shutdown...")
        self.running = False

    def load_bookmark(self) -> Tuple[int, int, List[str]]:
        """Loads the offset, inode, and deduplication cache from the bookmark file."""
        if os.path.exists(self.bookmark_file):
            try:
                with open(self.bookmark_file, "r") as f:
                    data = json.load(f)
                    return data.get("offset", 0), data.get("inode", 0), data.get("seen_ids", [])
            except Exception as e:
                logger.error(f"Failed to load bookmark: {e}. Starting fresh.")
        return 0, 0, []

    def save_bookmark(self, force: bool = False) -> None:
        """Saves offset, inode, and duplicate cache to the bookmark file."""
        current_time = time.time()
        if force or (current_time - self.last_bookmark_time >= 5.0):
            try:
                with open(self.bookmark_file, "w") as f:
                    json.dump({
                        "offset": self.current_offset,
                        "inode": self.current_inode,
                        "timestamp": current_time,
                        "seen_ids": list(self.seen_ids)
                    }, f)
                self.last_bookmark_time = current_time
            except Exception as e:
                logger.error(f"Failed to save bookmark: {e}")

    def _log_and_save_stats(self) -> None:
        uptime = int(time.time() - self.start_time)
        status_data = {
            "status": "running" if self.running else "shutting_down",
            "uptime_seconds": uptime,
            "stats": self.stats,
            "last_update": time.strftime("%Y-%m-%d %H:%M:%S")
        }
        
        try:
            with open(self.status_file, "w") as f:
                json.dump(status_data, f, indent=4)
        except Exception as e:
            logger.error(f"Failed to write status file: {e}")

        logger.info(
            f"Collector Stats | Uptime: {uptime}s | Read: {self.stats['alerts_read']} | "
            f"Sent: {self.stats['alerts_sent']} | Skipped (Level): {self.stats['alerts_skipped_low_level']} | "
            f"Skipped (Dup): {self.stats['alerts_skipped_duplicate']} | Batches: {self.stats['batches_sent']} | "
            f"DLQ: {self.stats['dlq_events']}"
        )

    def write_to_dlq(self) -> None:
        if not self.buffer:
            return
            
        timestamp = int(time.time())
        dlq_file = os.path.join(DLQ_DIR, f"failed_batch_{timestamp}.json")
        try:
            with open(dlq_file, "w") as f:
                json.dump(self.buffer, f, indent=2)
            logger.error(f"Max retries reached. Wrote {len(self.buffer)} alerts to DLQ: {dlq_file}")
            self.stats["dlq_events"] += 1
        except Exception as e:
            logger.error(f"CRITICAL: Failed to write to DLQ: {e}. Alerts lost.")
            
        self.buffer.clear()
        self.last_flush_time = time.time()

    def send_batch(self) -> bool:
        if not self.buffer:
            return True

        retries = 0
        batch_size = len(self.buffer)

        while self.running and retries <= MAX_RETRIES:
            try:
                logger.info(f"Sending batch of {batch_size} alerts to pipeline...")
                
                response = requests.post(
                    self.api_endpoint,
                    json=self.buffer,
                    headers={"Content-Type": "application/json"},
                    timeout=10
                )
                response.raise_for_status()
                
                logger.info("Pipeline response: OK. Batch processed successfully.")
                self.stats["alerts_sent"] += batch_size
                self.stats["batches_sent"] += 1
                
                self.buffer.clear()
                self.last_flush_time = time.time()
                self.save_bookmark(force=True)
                return True

            except requests.exceptions.RequestException as e:
                self.stats["api_failures"] += 1
                retries += 1
                
                if retries > MAX_RETRIES:
                    logger.error(f"API request failed after {MAX_RETRIES} retries: {e}")
                    self.write_to_dlq()
                    return False
                    
                sleep_time = min(30, (2 ** retries))
                logger.warning(f"API request failed: {e}. Retrying in {sleep_time} seconds (Attempt {retries}/{MAX_RETRIES}).")
                time.sleep(sleep_time)

        if self.buffer:
            self.write_to_dlq()
            
        return False

    def check_rotation(self) -> bool:
        try:
            stat = os.stat(self.alerts_file)
            if stat.st_ino != self.current_inode or stat.st_size < self.current_offset:
                logger.info("Log rotation detected. Reopening file.")
                self.stats["rotation_count"] += 1
                return True
        except FileNotFoundError:
            logger.warning(f"File {self.alerts_file} not found. Waiting for creation...")
        return False

    def run(self) -> None:
        logger.info(f"Collector started. Watching {self.alerts_file}")

        self.current_offset, self.current_inode, loaded_ids = self.load_bookmark()
        self.seen_ids.extend(loaded_ids)
        logger.info(f"Loaded bookmark: inode={self.current_inode}, offset={self.current_offset}, cached_ids={len(self.seen_ids)}")

        file_handle = None

        try:
            while self.running:
                current_time = time.time()
                
                if current_time - self.last_stats_time >= 60.0:
                    self._log_and_save_stats()
                    self.last_stats_time = current_time
                    
                self.save_bookmark(force=False)

                if file_handle is None:
                    try:
                        file_handle = open(self.alerts_file, "r")
                        stat = os.stat(self.alerts_file)

                        if stat.st_ino == self.current_inode and stat.st_size >= self.current_offset:
                            file_handle.seek(self.current_offset)
                        else:
                            logger.info("Starting from the beginning of a new file.")
                            self.current_offset = 0
                            self.current_inode = stat.st_ino
                    except FileNotFoundError:
                        time.sleep(2)
                        continue

                line = file_handle.readline()

                if not line:
                    if self.buffer and (current_time - self.last_flush_time) >= self.flush_interval:
                        self.send_batch()

                    if self.check_rotation():
                        file_handle.close()
                        file_handle = None
                        continue

                    time.sleep(0.5)
                    continue

                try:
                    alert = json.loads(line)
                    self.current_offset = file_handle.tell()
                    self.stats["alerts_read"] += 1
                    
                    alert_id = alert.get("id")
                    alert_level = alert.get("rule", {}).get("level", 0)
                    
                    if alert_id and alert_id in self.seen_ids:
                        self.stats["alerts_skipped_duplicate"] += 1
                        continue
                        
                    if alert_level < self.min_level:
                        self.stats["alerts_skipped_low_level"] += 1
                        if alert_id:
                            self.seen_ids.append(alert_id)
                        continue
                    
                    if alert_id:
                        self.seen_ids.append(alert_id)
                    
                    self.buffer.append(alert)

                except json.JSONDecodeError:
                    logger.error(f"Malformed JSON skipped at offset {self.current_offset}")
                    self.current_offset = file_handle.tell()

                if len(self.buffer) >= self.batch_size:
                    self.send_batch()

        finally:
            logger.info("Flushing remaining alerts before shutdown...")
            if self.buffer:
                self.send_batch()
            
            self._log_and_save_stats()
            self.save_bookmark(force=True)
            
            if file_handle and not file_handle.closed:
                file_handle.close()
                
            logger.info("Shutdown complete.")
            sys.exit(0)

if __name__ == "__main__":
    service = WazuhCollectorService()
    service.run()