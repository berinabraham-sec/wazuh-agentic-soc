/**
 * Wazuh Configuration
 * 
 * This module manages connections to Wazuh Indexer and API
 * for retrieving vulnerability alerts and agent information.
 */

const dotenv = require('dotenv');
const path = require('path');
const axios = require('axios');
const https = require('https');

dotenv.config({ path: path.join(__dirname, '../.env') });

class WazuhConfig {
    constructor() {
        this.indexerUrl = process.env.WAZUH_INDEXER_URL || 'https://127.0.0.1:9200';
        this.indexerUsername = process.env.WAZUH_INDEXER_USERNAME || 'indexer_agentic';
        this.indexerPassword = process.env.WAZUH_INDEXER_PASSWORD || '';
        this.indexPattern = process.env.WAZUH_INDEXER_INDEX || 'wazuh-states-vulnerabilities-*';
        
        this.apiUrl = process.env.WAZUH_API_URL || 'https://127.0.0.1:55000';
        this.apiUsername = process.env.WAZUH_API_USERNAME || 'wazuh_agentic';
        this.apiPassword = process.env.WAZUH_API_PASSWORD || '';
        this.sslVerify = process.env.WAZUH_API_SSL_VERIFY === 'true';
        
        this.httpsAgent = new https.Agent({
            rejectUnauthorized: this.sslVerify
        });
    }

    async getVulnerabilityAlerts(limit = 10) {
        const query = {
            query: {
                bool: {
                    must: [
                        { term: { 'vulnerability.status': 'PENDING' } }
                    ]
                }
            },
            sort: [
                { '@timestamp': { order: 'desc' } }
            ],
            size: limit
        };

        const url = `${this.indexerUrl}/${this.indexPattern}/_search`;
        const auth = Buffer.from(`${this.indexerUsername}:${this.indexerPassword}`).toString('base64');

        try {
            const response = await axios.post(url, query, {
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Basic ${auth}`
                },
                httpsAgent: this.httpsAgent,
                timeout: 30000
            });

            const hits = response.data.hits?.hits || [];
            return hits.map(hit => ({
                id: hit._id,
                timestamp: hit._source['@timestamp'],
                rule: hit._source.rule || {},
                agent: hit._source.agent || {},
                data: hit._source.data || {},
                vulnerability: hit._source.vulnerability || {}
            }));
        } catch (error) {
            console.error('Failed to fetch vulnerability alerts:', error.message);
            return [];
        }
    }

    async getAgent(agentId) {
        const url = `${this.apiUrl}/agents/${agentId}`;
        const auth = Buffer.from(`${this.apiUsername}:${this.apiPassword}`).toString('base64');

        try {
            const response = await axios.get(url, {
                headers: {
                    'Authorization': `Basic ${auth}`
                },
                httpsAgent: this.httpsAgent,
                timeout: 10000
            });

            return response.data.data || null;
        } catch (error) {
            console.error(`Failed to fetch agent ${agentId}:`, error.message);
            return null;
        }
    }

    async getVulnerableAgents() {
        const url = `${this.apiUrl}/vulnerability/agents`;
        const auth = Buffer.from(`${this.apiUsername}:${this.apiPassword}`).toString('base64');

        try {
            const response = await axios.get(url, {
                headers: {
                    'Authorization': `Basic ${auth}`
                },
                httpsAgent: this.httpsAgent,
                timeout: 15000
            });

            return response.data.data?.affected_items || [];
        } catch (error) {
            console.error('Failed to fetch vulnerable agents:', error.message);
            return [];
        }
    }
}

module.exports = WazuhConfig;