# AI-SOC Version 1.0

AI-SOC is a lightweight, local automation framework designed to bridge the gap between **Wazuh SIEM** alerts and **Large Language Models (Ollama)**. It provides SOC analysts with instant, AI-generated technical assessments of security incidents.

## Features
- **Automated Analysis**: Batch processes Wazuh alerts using local AI.
- **Priority-First**: Automatically sorts and analyzes the most severe threats first.
- **IOC & MITRE Extraction**: Automatically identifies IPs, hashes, and ATT&CK techniques.
- **Professional Reporting**: Generates clean Markdown reports and JSON data logs.
- **Local & Private**: No data leaves your infrastructure; uses local Ollama instances.


git clone https://github.com/bharathsorakundla/AI-SOC.git
cd AI-SOC
pip install -r requirements.txt
pip install -r dashboard/requirements.txt
2. Pull the local model and start Ollama:
ollama run llama3.2:3b
3. Start the FastAPI backend:
uvicorn backend.api.main:app --reload --port 8000
4. Start the Streamlit dashboard (in a second terminal):
streamlit run dashboard/Home.py
## Screenshots

### Home — Mission Briefing
![Home — Mission Briefing](screenshots/01-home-mission-briefing.png)

### Command Center Dashboard
![Command Center Dashboard](screenshots/02-command-center-dashboard.png)

### SIEM Live Alerts
![SIEM Live Alerts](screenshots/03-siem-live-alerts.png)

### Incident Manager
![Incident Manager](screenshots/04-incident-manager.png)

### SOC Copilot
![SOC Copilot](screenshots/05-soc-copilot.png)

### Threat Intelligence Portal
![Threat Intelligence Portal](screenshots/06-threat-intel.png)

### MITRE Command Center
![MITRE Command Center](screenshots/07-mitre-attack.png)

### Investigative Reports
![Investigative Reports](screenshots/08-reports.png)

### Monitored Agents
![Monitored Agents](screenshots/09-agents.png)

### AI-SOC Settings
![AI-SOC Settings](screenshots/10-settings.png)

### Native Wazuh Endpoints
![Native Wazuh Endpoints](screenshots/11-wazuh-endpoints.png)
