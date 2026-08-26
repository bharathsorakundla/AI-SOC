# backend/ai/ollama_client.py
import requests
import json
import logging
from typing import Generator

logger = logging.getLogger(__name__)

class OllamaClient:
    """Client for Ollama with support for real-time streaming."""

    def __init__(self, model: str = "llama3.2:3b", base_url: str = "http://localhost:11434"):
        self.model = model
        self.url = f"{base_url}/api/generate"

    def generate(self, prompt: str, stream: bool = True) -> Generator[str, None, None]:
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": stream,
            "options": {
                "temperature": 0.1,
                "num_ctx": 8192
            }
        }

        try:
            response = requests.post(self.url, json=payload, stream=stream, timeout=120)
            response.raise_for_status()

            if stream:
                for line in response.iter_lines():
                    if line:
                        chunk = json.loads(line.decode('utf-8'))
                        yield chunk.get("response", "")
                        if chunk.get("done"):
                            break
            else:
                yield response.json().get("response", "")

        except Exception as e:
            logger.error(f"Ollama Connection Error: {e}")
            yield f"ERROR: {str(e)}"
