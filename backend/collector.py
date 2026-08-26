# backend/collector.py
import json
import logging
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

class WazuhCollector:
    """Handles the ingestion of raw alerts from local files or data streams."""

    def load_from_file(self, file_path: str) -> List[Dict[str, Any]]:
        """
        Loads alerts from a local JSON file. 
        Supports both single JSON objects and JSON arrays.
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                if isinstance(data, list):
                    return data
                return [data]
        except (json.JSONDecodeError, FileNotFoundError) as e:
            logger.error(f"Failed to load alerts from {file_path}: {e}")
            return []

    def validate_schema(self, raw_data: Dict[str, Any]) -> bool:
        """
        Validates the alert contains core Wazuh keys.
        Supports both flat and _source wrapped formats.
        """
        # Detection logic for wrapped vs flat
        data = raw_data.get("_source", raw_data)
        required = ["id", "timestamp", "rule", "agent"]
        return all(key in data for key in required)
