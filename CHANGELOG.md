# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-06-26

### Added
- **SSH Integration**: Secure connection to remote Wazuh Manager using Paramiko.
- **Alert Retrieval**: High-buffer log tailing to ensure significant data capture.
- **Hybrid IOC Extraction**: Field-based extraction combined with regex fallback for IPs and Hashes.
- **MITRE ATT&CK Support**: Extraction of Tactics, Techniques, and IDs directly from Wazuh rules.
- **Ollama Integration**: Automated batch analysis using local LLMs (llama3.2:3b).
- **Rich Terminal UI**: Professional console dashboards, tables, and status updates.
- **Automated Reporting**: Generation of timestamped Markdown analysis and raw JSON archives.
- **Operational Logging**: Persistent logging to `ai_soc.log` for troubleshooting.

### Improved
- **Severity Prioritization**: Alerts are sorted by severity (Level 15 down to 0) to focus analyst attention.
- **Prompt Engineering**: Senior SOC Analyst persona with strict guidelines on false positives.
- **Report Metadata**: Standardized headers including Host, Model, and Execution metrics.
- **Config Validation**: Graceful handling of invalid ports and missing environment variables.

### Security
- **Credential Management**: Full support for `.env` files to prevent credential leakage.
- **SSH Policy Note**: Documentation regarding host key verification for production environments.