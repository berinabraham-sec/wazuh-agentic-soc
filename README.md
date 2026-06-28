# Wazuh Agentic SOC Pipeline

A fully local, multi-agent Security Operations Center (SOC) framework that ingests live CVE vulnerability alerts from a Wazuh SIEM, formulates mitigation strategies using an "Architect" Agent, and generates executable remediation scripts using a "Worker" Agent.

---

## Overview

The Wazuh Agentic SOC Pipeline is a cutting-edge security automation platform that demonstrates the practical application of large language models to autonomous security operations. It integrates three core components:

1. Wazuh SIEM: Provides real-time vulnerability detection and alerting
2. Architect Agent (Qwen 2.5 14B): Analyzes vulnerabilities and creates mitigation strategies
3. Worker Agent (Llama 3.1 8B): Converts mitigation plans into deployable bash scripts

### Key Capabilities

- 100% Local Processing: No data leaves your network, no API costs
- Multi-Agent Orchestration: Specialized agents handle different tasks
- Wazuh Integration: Real-time vulnerability alert ingestion
- Automated Remediation: Executable scripts generated autonomously
- Low VRAM Optimization: Runs on standard 12GB GPUs
- Human-in-the-Loop: Configurable approval workflows

---

## Features

### Multi-Agent Orchestration

| Agent | Model | Function |
|-------|-------|----------|
| Architect Agent | Qwen 2.5 Coder 14B | Analyzes vulnerability, creates mitigation strategy |
| Worker Agent | Llama 3.1 8B | Generates executable bash scripts |
| Orchestrator | Node.js | Manages pipeline flow and integration |

### Wazuh Integration

- Real-time Ingestion: Queries Wazuh Indexer for pending CVE alerts
- Agent Information: Retrieves agent details from Wazuh API
- Vulnerability Tracking: Monitors CVE status and remediation progress

### Autonomous Remediation

- Strategy Generation: AI creates step-by-step remediation plans
- Script Generation: Converts plans to production-ready bash scripts
- Dry-Run Mode: Safe testing before execution
- Audit Trail: Complete logging of all actions

### Reporting

- HTML Reports: Professional remediation dashboards
- Investigation Logs: JSON-formatted audit trail
- Script Outputs: Executable remediation scripts

---

## Installation

### Prerequisites

- Node.js 18 or higher
- Ollama installed and running
- Wazuh 4.8+ (optional for production, mock mode available)

### Step 1: Install Ollama

curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5-coder:14b
ollama pull llama3.1:8b

### Step 2: Create Project Directory

mkdir wazuh-agentic-soc
cd wazuh-agentic-soc

### Step 3: Initialize Project

npm init -y

### Step 4: Install Dependencies

npm install axios dotenv

### Step 5: Create All Files

Create the following files in your project directory:
- index.js (main pipeline file)
- package.json
- .env.example
- .gitignore
- mock_alert.json

### Step 6: Configure Environment

cp .env.example .env
# Edit .env with your configuration

### Step 7: Run the Pipeline

npm start

---

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| OLLAMA_HOST | http://localhost:11434 | Ollama API endpoint |
| ARCHITECT_MODEL | qwen2.5-coder:14b | Model for Architect Agent |
| WORKER_MODEL | llama3.1:8b | Model for Worker Agent |
| WAZUH_INDEXER_URL | https://127.0.0.1:9200 | Wazuh Indexer URL |
| WAZUH_INDEXER_USERNAME | indexer_agentic | Wazuh Indexer username |
| WAZUH_INDEXER_PASSWORD | change_me | Wazuh Indexer password |
| WAZUH_INDEXER_INDEX | wazuh-states-vulnerabilities-* | Index pattern for vulnerabilities |
| PIPELINE_INTERVAL | 300 | Seconds between pipeline cycles |
| MAX_ALERTS_PER_CYCLE | 10 | Maximum alerts per cycle |
| HUMAN_IN_THE_LOOP | true | Enable human approval workflow |
| LOG_DIR | ./logs | Log directory |
| REPORT_DIR | ./reports | Report directory |
| SCRIPT_DIR | ./scripts | Script output directory |

---

## Usage

### Mock Mode

When Wazuh is not available, the pipeline uses mock_alert.json for testing:

npm start

Expected Output:
- The Architect reads mock_alert.json
- Passes the strategy to the Worker
- Generates patch_CVE-2026-1234.sh in the scripts/ directory

### Production Mode

When connected to a live Wazuh environment, the pipeline will:
1. Query the Elasticsearch wazuh-states-vulnerabilities-* index
2. Parse live CVE alerts
3. Automatically write patches for your infrastructure

### Human-in-the-Loop Approval

The pipeline can require human approval before executing remediation scripts. The approval workflow is:

PROPOSED -> APPROVED -> EXECUTED

Policy checks include:
- Allowlist verification
- Confidence scoring
- Risk level assessment
- Time window validation
- Rate limiting
- Idempotency checks

---

## Outputs

### Remediation Scripts

The pipeline generates production-ready bash scripts in the scripts/ directory:

scripts/
- patch_CVE-2026-1234.sh
- patch_CVE-2026-4567.sh
- patch_CVE-2026-8910.sh

### Reports

Each pipeline cycle generates an HTML report in the reports/ directory:

reports/
- remediation_report_20260628_100000.html

### Investigation Logs

All investigations are recorded in investigations/investigations.json:

[
    {
        "id": "INV-1719584000000",
        "timestamp": "2026-06-28T10:00:00.000Z",
        "cve": "CVE-2026-1234",
        "severity": "CRITICAL",
        "agent_name": "ubuntu-server-01",
        "script_generated": "patch_CVE-2026-1234.sh",
        "status": "COMPLETED"
    }
]

---

## Project Structure

wazuh-agentic-soc/
- README.md                    # Documentation
- package.json                 # Node.js dependencies
- .env.example                 # Environment variables template
- .gitignore                   # Git ignore file
- mock_alert.json              # Sample alert for testing
- index.js                     # Main pipeline orchestrator
- logs/                        # Execution logs
- reports/                     # Generated reports
- scripts/                     # Generated remediation scripts
- investigations/              # Investigation results

---

## Troubleshooting

### Ollama Connection Failed

Check if Ollama is running:
curl http://localhost:11434/api/tags

Start Ollama:
ollama serve

### Wazuh Connection Failed

Verify Wazuh Indexer is accessible:
curl -k -u indexer_agentic:password https://127.0.0.1:9200

### Permission Denied on Script Execution

Make scripts executable:
chmod +x scripts/*.sh

---

## Advanced Features

### Integration with Slack

Configure Slack approval buttons for critical actions:

SLACK_APP_TOKEN=xapp-...
SLACK_BOT_TOKEN=xoxb-...

### Policy Enforcement

Define policies for different action types:

const RESPONSE_POLICY = {
    "block_ip": { auto_threshold: 0.85, scope: "edge_firewall" },
    "isolate_host": { auto_threshold: 0.90, scope: "edr_platform" },
    "disable_account": { auto_threshold: 0.95, require_human: true },
    "create_case": { auto_threshold: 0.00 }
};

---

## Author

berinabraham-sec

GitHub: https://github.com/berinabraham-sec

---

## License

MIT License

---

## References

- Wazuh SIEM: https://wazuh.com/
- Ollama: https://ollama.ai/
- Qwen 2.5 Coder: https://ollama.com/library/qwen2.5-coder
- Llama 3.1: https://ollama.com/library/llama3.1

---

## Quick Reference

### Key Commands

| Command | Description |
|---------|-------------|
| npm start | Run the pipeline |
| npm install | Install dependencies |
| chmod +x scripts/*.sh | Make scripts executable |

### Agents and Models

| Agent | Model | Purpose |
|-------|-------|---------|
| Architect | qwen2.5-coder:14b | Vulnerability analysis and mitigation planning |
| Worker | llama3.1:8b | Script generation |

### Environment Variables

| Variable | Description |
|----------|-------------|
| ARCHITECT_MODEL | Model for Architect Agent |
| WORKER_MODEL | Model for Worker Agent |
| PIPELINE_INTERVAL | Seconds between cycles |
| MAX_ALERTS_PER_CYCLE | Maximum alerts per cycle |
| HUMAN_IN_THE_LOOP | Enable approval workflow |

---

End of Documentation