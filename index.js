#!/usr/bin/env node

/**
 * Wazuh Agentic SOC Pipeline
 * 
 * A fully local, multi-agent Security Operations Center framework that:
 * 1. Ingests real-time CVE vulnerability alerts from Wazuh SIEM
 * 2. Uses an "Architect" Agent to formulate mitigation strategies
 * 3. Uses a "Worker" Agent to write deployable remediation scripts
 * 4. Generates comprehensive reports and audit trails
 * 
 * Author: berinabraham-sec
 * Version: 2.0.0
 */

const dotenv = require('dotenv');
const path = require('path');
const fs = require('fs');
const WazuhConfig = require('./config/wazuh-config');
const OllamaConfig = require('./config/ollama-config');

dotenv.config({ path: path.join(__dirname, '.env') });

const config = {
    interval: parseInt(process.env.PIPELINE_INTERVAL) || 300,
    maxAlerts: parseInt(process.env.MAX_ALERTS_PER_CYCLE) || 10,
    autoApproveThreshold: parseFloat(process.env.AUTO_APPROVE_THRESHOLD) || 0.85,
    humanInTheLoop: process.env.HUMAN_IN_THE_LOOP !== 'false',
    logDir: process.env.LOG_DIR || './logs',
    reportDir: process.env.REPORT_DIR || './reports',
    scriptDir: process.env.SCRIPT_DIR || './scripts',
    investigationsFile: './investigations/investigations.json'
};

const wazuh = new WazuhConfig();
const ollama = new OllamaConfig();

[config.logDir, config.reportDir, config.scriptDir, path.dirname(config.investigationsFile)].forEach(dir => {
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
});

class Logger {
    constructor() {
        this.logFile = path.join(config.logDir, 'pipeline.log');
    }

    info(message) { this._write('INFO', message); }
    warn(message) { this._write('WARN', message); }
    error(message) { this._write('ERROR', message); }
    success(message) { this._write('SUCCESS', message); }

    _write(level, message) {
        const timestamp = new Date().toISOString();
        const logLine = `[${timestamp}] [${level}] ${message}`;
        console.log(logLine);
        fs.appendFileSync(this.logFile, logLine + '\n');
    }
}

const logger = new Logger();

class WazuhAgenticSOC {
    constructor() {
        this.investigations = this._loadInvestigations();
        this.isRunning = false;
    }

    _loadInvestigations() {
        try {
            if (fs.existsSync(config.investigationsFile)) {
                return JSON.parse(fs.readFileSync(config.investigationsFile, 'utf8'));
            }
        } catch (error) {
            logger.warn('Failed to load investigations, starting fresh');
        }
        return [];
    }

    _saveInvestigations() {
        try {
            fs.writeFileSync(config.investigationsFile, JSON.stringify(this.investigations, null, 2));
        } catch (error) {
            logger.error(`Failed to save investigations: ${error.message}`);
        }
    }

    async _queryOllama(prompt, model) {
        const response = await fetch(`${ollama.host}/api/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model: model,
                prompt: prompt,
                stream: false,
                temperature: 0.3,
                max_tokens: 4096
            }),
            signal: AbortSignal.timeout(ollama.timeout)
        });

        if (!response.ok) {
            throw new Error(`Ollama API error: ${response.status}`);
        }

        const data = await response.json();
        return data.response;
    }

    _parseJSONResponse(response) {
        try {
            const jsonMatch = response.match(/\{[\s\S]*\}/);
            if (jsonMatch) {
                return JSON.parse(jsonMatch[0]);
            }
            throw new Error('No JSON found in response');
        } catch (error) {
            logger.error(`Failed to parse LLM response: ${error.message}`);
            return null;
        }
    }

    async _runArchitect(alert) {
        logger.info(`[Architect] Analyzing vulnerability: ${alert.data?.cve || 'Unknown'}`);
        const prompt = ollama.buildArchitectPrompt(alert);
        const response = await this._queryOllama(prompt, ollama.architectModel);
        const plan = this._parseJSONResponse(response);
        if (!plan) {
            throw new Error('Architect failed to create mitigation plan');
        }
        logger.info(`[Architect] Plan created: ${plan.severity_assessment} severity`);
        return plan;
    }

    async _runWorker(architectPlan, alert) {
        logger.info('[Worker] Generating remediation script');
        const prompt = ollama.buildWorkerPrompt(architectPlan, alert);
        const response = await this._queryOllama(prompt, ollama.workerModel);
        const scriptData = this._parseJSONResponse(response);
        if (!scriptData) {
            throw new Error('Worker failed to generate script');
        }

        const scriptName = scriptData.script_name || `patch_${alert.data?.cve || 'unknown'}.sh`;
        const scriptPath = path.join(config.scriptDir, scriptName);

        const scriptContent = `#!/bin/bash
# ${scriptName}
# Generated by Wazuh Agentic SOC Pipeline
# Date: ${new Date().toISOString()}
# CVE: ${alert.data?.cve || 'Unknown'}

set -e
set -o pipefail

DRY_RUN=${process.env.DRY_RUN:-false}

if [ "$DRY_RUN" = true ]; then
    echo "[DRY RUN] Would execute: ${scriptData.script_summary || ''}"
    exit 0
fi

${scriptData.script_content}

echo "[SUCCESS] Remediation completed successfully"
`;

        fs.writeFileSync(scriptPath, scriptContent);
        fs.chmodSync(scriptPath, 0o755);

        logger.success(`[Worker] Script saved: ${scriptPath}`);
        return scriptData;
    }

    async _processAlert(alert) {
        logger.info(`Processing alert: ${alert.rule?.name || 'Unknown'}`);
        try {
            const architectPlan = await this._runArchitect(alert);
            const scriptData = await this._runWorker(architectPlan, alert);

            const investigation = {
                id: `INV-${Date.now()}`,
                timestamp: new Date().toISOString(),
                cve: alert.data?.cve || 'Unknown',
                severity: architectPlan.severity_assessment || 'UNKNOWN',
                agent_id: alert.agent?.id || 'Unknown',
                agent_name: alert.agent?.name || 'Unknown',
                remediation_plan: architectPlan,
                script_generated: scriptData.script_name || 'Unknown',
                status: 'COMPLETED'
            };

            this.investigations.push(investigation);
            this._saveInvestigations();

            logger.success(`Processing complete for: ${alert.data?.cve || 'Unknown'}`);
            return investigation;

        } catch (error) {
            logger.error(`Failed to process alert: ${error.message}`);
            return null;
        }
    }

    async runCycle() {
        if (this.isRunning) {
            logger.warn('Pipeline is already running');
            return;
        }

        this.isRunning = true;
        logger.info('Starting pipeline cycle');

        try {
            let alerts;
            try {
                alerts = await wazuh.getVulnerabilityAlerts(config.maxAlerts);
                logger.info(`Retrieved ${alerts.length} alerts from Wazuh Indexer`);
            } catch (error) {
                logger.warn(`Failed to fetch alerts from Wazuh: ${error.message}`);
                logger.info('Falling back to mock mode');
                alerts = this._getMockAlerts();
            }

            if (alerts.length === 0) {
                logger.info('No pending alerts found');
                this.isRunning = false;
                return;
            }

            const results = [];
            for (const alert of alerts) {
                const result = await this._processAlert(alert);
                if (result) {
                    results.push(result);
                }
            }

            if (results.length > 0) {
                this._generateReport(results);
            }

            logger.info(`Pipeline cycle completed. Processed ${results.length} alerts`);

        } catch (error) {
            logger.error(`Pipeline cycle failed: ${error.message}`);
        } finally {
            this.isRunning = false;
        }
    }

    _getMockAlerts() {
        try {
            const mockData = fs.readFileSync(path.join(__dirname, 'mock_alert.json'), 'utf8');
            return [JSON.parse(mockData)];
        } catch {
            return [{
                timestamp: new Date().toISOString(),
                rule: { id: '12345', name: 'Mock CVE Alert', severity: '12' },
                agent: { id: '001', name: 'test-server' },
                data: { cve: 'CVE-2026-1234', cvss: 9.8, package: 'openssl', version: '3.0.2' }
            }];
        }
    }

    _generateReport(results) {
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const reportPath = path.join(config.reportDir, `remediation_report_${timestamp}.html`);

        const html = `<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>Wazuh Agentic SOC - Remediation Report</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0a0a1a; color: #e0e0e0; padding: 20px; }
.container { max-width: 1400px; margin: 0 auto; background: #12122a; padding: 30px; border-radius: 8px; border: 1px solid #2a2a4a; }
h1 { color: #00d4ff; border-bottom: 2px solid #00d4ff; padding-bottom: 15px; }
.header { display: flex; gap: 30px; margin: 20px 0; padding: 15px; background: #1a1a3a; border-radius: 4px; flex-wrap: wrap; }
.stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }
.stat-card { background: #1a1a3a; padding: 20px; border-radius: 6px; text-align: center; border: 1px solid #2a2a4a; }
.stat-card .number { font-size: 36px; font-weight: bold; color: #00d4ff; }
.stat-card .label { font-size: 12px; color: #8888aa; }
.finding { padding: 15px; margin: 10px 0; border-radius: 4px; border-left: 4px solid #444; background: #1a1a3a; }
.finding-CRITICAL { border-left-color: #ff0040; background: #2a0a1a; }
.finding-HIGH { border-left-color: #ff6600; background: #2a1a0a; }
.finding-MEDIUM { border-left-color: #ffcc00; background: #2a2a0a; }
.finding-LOW { border-left-color: #00cc66; background: #0a2a1a; }
.footer { margin-top: 30px; padding-top: 15px; border-top: 1px solid #2a2a4a; font-size: 12px; color: #666688; text-align: center; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 10px; font-size: 11px; }
.badge-CRITICAL { background: #ff0040; }
.badge-HIGH { background: #ff6600; }
.badge-MEDIUM { background: #ffcc00; color: #0a0a1a; }
.badge-LOW { background: #00cc66; color: #0a0a1a; }
</style>
</head>
<body>
<div class="container">
<h1>Wazuh Agentic SOC - Remediation Report</h1>
<div class="header">
<div><strong>Generated:</strong> ${new Date().toISOString()}</div>
<div><strong>Alerts Processed:</strong> ${results.length}</div>
</div>
<h2>Remediation Results</h2>
${results.map(r => `
<div class="finding finding-${r.severity || 'MEDIUM'}">
<div><strong>CVE:</strong> ${r.cve} <span class="badge badge-${r.severity || 'MEDIUM'}">${r.severity || 'UNKNOWN'}</span></div>
<div><strong>Agent:</strong> ${r.agent_name} (${r.agent_id})</div>
<div><strong>Script:</strong> ${r.script_generated}</div>
<div><strong>Status:</strong> ${r.status}</div>
</div>
`).join('')}
<div class="footer">Generated by Wazuh Agentic SOC Pipeline v2.0.0</div>
</div>
</body>
</html>`;

        fs.writeFileSync(reportPath, html);
        logger.info(`Report saved: ${reportPath}`);
    }

    async start() {
        logger.info('Wazuh Agentic SOC Pipeline started');
        logger.info(`Models: Architect=${ollama.architectModel}, Worker=${ollama.workerModel}`);
        await this.runCycle();
        setInterval(async () => {
            await this.runCycle();
        }, config.interval * 1000);
    }
}

if (require.main === module) {
    const pipeline = new WazuhAgenticSOC();

    process.on('SIGINT', () => {
        console.log('\nShutting down pipeline...');
        process.exit(0);
    });

    process.on('SIGTERM', () => {
        console.log('\nShutting down pipeline...');
        process.exit(0);
    });

    pipeline.start().catch(error => {
        console.error('Pipeline failed to start:', error.message);
        process.exit(1);
    });
}

module.exports = WazuhAgenticSOC;