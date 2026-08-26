# backend/api/config.py
import os
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    """
    API Configuration settings using Pydantic backend.
    Defines all environment variables required for both the FastAPI layer 
    and the underlying AI-SOC backend modules.
    """
    # FastAPI Specific Settings
    PROJECT_NAME: str = "AI-SOC Enterprise API"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    LOG_LEVEL: str = "INFO"
    REPORT_OUTPUT_DIR: str = "reports"

    # Wazuh SSH Settings
    SSH_HOST: str = "localhost"
    SSH_PORT: int = 22
    SSH_USER: str = "bharath"
    SSH_PASS: str = ""

    # AI Engine Settings
    OLLAMA_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.2:3b"

    # Threat Intelligence API Keys
    VT_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""

    # Pydantic Settings V2 Configuration
    # extra='ignore' prevents ValidationError when .env contains extra variables
    model_config = SettingsConfigDict(
        env_file=".env", 
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"  
    )

# Instantiate as a singleton to be used across the backend.api package
settings = Settings()



