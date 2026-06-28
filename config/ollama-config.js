/**
 * Ollama Configuration
 * 
 * This module manages connections to the local Ollama instance
 * and provides model selection and prompt construction for
 * the multi-agent SOC pipeline.
 */

const dotenv = require('dotenv');
const path = require('path');

dotenv.config({ path: path.join(__dirname, '../.env') });

class OllamaConfig {
    constructor() {
        this.host = process.env.OLLAMA_HOST || 'http://localhost:11434';
        this.architectModel = process.env.ARCHITECT_MODEL || 'qwen2.5-coder:14b';
        this.workerModel = process.env.WORKER_MODEL || 'llama3.1:8b';
        this.timeout = 120000;
    }

    buildArchitectPrompt(alert) {
        const vulnerability = alert.data || {};
        return `
You are a Senior Security Architect specializing in vulnerability remediation. Analyze the following CVE alert and create a detailed mitigation strategy.

ALERT DETAILS:
- CVE ID: ${vulnerability.cve || 'Unknown'}
- CVSS Score: ${vulnerability.cvss || 'Unknown'}
- Package: ${vulnerability.package || 'Unknown'}
- Current Version: ${vulnerability.version || 'Unknown'}
- Description: ${alert.rule?.description || 'No description available'}
- Severity: ${alert.rule?.severity || 'Unknown'}

Your task:
1. Assess the severity and potential impact of this vulnerability
2. Research the appropriate fix or mitigation
3. Determine if a patch is available
4. Create a step-by-step remediation plan

Provide your response in the following JSON format:
{
    "severity_assessment": "string - CRITICAL, HIGH, MEDIUM, LOW",
    "impact_analysis": "string - what could happen if exploited",
    "remediation_steps": ["step1", "step2", "step3"],
    "estimated_completion_time": "string - e.g., 15 minutes, 2 hours",
    "risk_if_not_patched": "string - consequences of inaction",
    "recommended_controls": ["control1", "control2"],
    "prerequisites": ["prerequisite1", "prerequisite2"]
}
`;
    }

    buildWorkerPrompt(architectResponse, alert) {
        const vulnerability = alert.data || {};
        return `
You are a Senior Automation Engineer. Your task is to convert the following remediation strategy into executable bash scripts.

ARCHITECT'S MITIGATION STRATEGY:
${JSON.stringify(architectResponse, null, 2)}

VULNERABILITY DETAILS:
- CVE ID: ${vulnerability.cve || 'Unknown'}
- Package: ${vulnerability.package || 'Unknown'}
- Current Version: ${vulnerability.version || 'Unknown'}

Your task:
1. Write a bash script that implements the remediation steps
2. Include input validation, error handling, and logging
3. Add execution safeguards (dry-run mode, confirmation prompts)
4. Provide a summary of what the script accomplishes

Return your response as JSON:
{
    "script_content": "bash script content",
    "script_name": "patch_CVE-XXXX.sh",
    "script_summary": "what this script does",
    "dry_run_enabled": true,
    "prerequisites": ["what's needed before execution"],
    "verification_steps": ["how to verify successful patching"]
}
`;
    }
}

module.exports = OllamaConfig;