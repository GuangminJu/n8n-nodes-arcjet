import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const require = createRequire(import.meta.url);

describe('n8n community package manifest, credentials, node metadata, and example workflow', () => {
	it('declares valid n8n community node metadata and all compiled entrypoints exist', () => {
		const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));

		assert.equal(pkg.name, 'n8n-nodes-arcjet');
		assert.ok(pkg.keywords.includes('n8n-community-node-package'));
		assert.equal(pkg.n8n.n8nNodesApiVersion, 1);
		assert.ok(Array.isArray(pkg.n8n.nodes) && pkg.n8n.nodes.length === 1);
		assert.ok(Array.isArray(pkg.n8n.credentials) && pkg.n8n.credentials.length === 1);

		for (const relPath of [...pkg.n8n.nodes, ...pkg.n8n.credentials]) {
			const abs = path.join(repoRoot, relPath);
			assert.equal(fs.existsSync(abs), true, `Missing compiled n8n artifact: ${relPath}`);
		}

		// SVG icon copied to dist/
		assert.equal(
			fs.existsSync(path.join(repoRoot, 'dist/nodes/Arcjet/arcjet.svg')),
			true,
			'Compiled node icon dist/nodes/Arcjet/arcjet.svg must exist',
		);

		// Published package ships README.md and MIT LICENSE with clean UTF-8 LF endings
		for (const doc of ['README.md', 'LICENSE']) {
			const buf = fs.readFileSync(path.join(repoRoot, doc));
			assert.ok(buf.length > 0, `${doc} must be non-empty`);
			assert.equal(
				buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf,
				false,
				`${doc} must not contain a UTF-8 BOM`,
			);
			assert.equal(buf.includes(0x0d), false, `${doc} must use pure LF line endings`);
		}
	});

	it('loads ArcjetApi credential and Arcjet node with usableAsTool:true', () => {
		const { ArcjetApi } = require('../dist/credentials/ArcjetApi.credentials.js');
		const { Arcjet } = require('../dist/nodes/Arcjet/Arcjet.node.js');

		const cred = new ArcjetApi();
		assert.equal(cred.name, 'arcjetApi');
		const apiKeyField = cred.properties.find((p) => p.name === 'apiKey');
		assert.ok(apiKeyField !== undefined);
		assert.equal(apiKeyField.typeOptions?.password, true);
		const baseUrlField = cred.properties.find((p) => p.name === 'baseUrl');
		assert.equal(baseUrlField.default, 'https://decide.arcjet.com');
		assert.equal(cred.test.request.url, '/proto.decide.v1alpha1.DecideService/Decide');

		const node = new Arcjet();
		assert.equal(node.description.name, 'arcjet');
		assert.equal(node.description.usableAsTool, true);
		assert.deepEqual(node.description.inputs, ['main']);
		assert.deepEqual(node.description.outputs, ['main']);
		assert.equal(node.description.credentials[0].name, 'arcjetApi');
	});

	it('ships a valid, importable n8n example workflow JSON with verified node references and guardrail params', () => {
		const { parseGuardrailRequest } = require('../dist/index.js');
		const workflowPath = path.join(
			repoRoot,
			'examples',
			'webhook-ai-agent-guardrail.workflow.json',
		);
		const workflow = JSON.parse(fs.readFileSync(workflowPath, 'utf8'));

		assert.equal(typeof workflow.name, 'string');
		assert.ok(Array.isArray(workflow.nodes) && workflow.nodes.length >= 6);
		assert.equal(typeof workflow.connections, 'object');
		assert.equal(workflow.settings.executionOrder, 'v1');

		const nodeNames = new Set(workflow.nodes.map((n) => n.name));
		assert.equal(nodeNames.size, workflow.nodes.length, 'Every workflow node must have a unique name');

		// Every connection source and target must exist
		for (const [sourceName, outputs] of Object.entries(workflow.connections)) {
			assert.ok(nodeNames.has(sourceName), `Connection source "${sourceName}" does not exist`);
			for (const branches of Object.values(outputs)) {
				for (const branch of branches) {
					for (const edge of branch) {
						assert.ok(nodeNames.has(edge.node), `Connection target "${edge.node}" does not exist`);
					}
				}
			}
		}

		// Verify Arcjet guardrail nodes and AI tool node
		const arcjetNodes = workflow.nodes.filter(
			(n) => n.type === 'n8n-nodes-arcjet.arcjet' || n.type === 'n8n-nodes-arcjet.arcjetTool',
		);
		const ops = new Set(arcjetNodes.map((n) => n.parameters.operation));
		assert.ok(ops.has('detectBot'), 'Example workflow must include Bot Protection');
		assert.ok(ops.has('rateLimit'), 'Example workflow must include Rate Limit');
		assert.ok(ops.has('sensitiveInfo'), 'Example workflow must include PII Redaction');
		assert.ok(ops.has('validateEmail'), 'Example workflow must include Email Validation');

		// Verify AI Agent receives redactedText before LLM call
		const aiAgent = workflow.nodes.find((n) => n.type === '@n8n/n8n-nodes-langchain.agent');
		assert.ok(aiAgent !== undefined);
		assert.equal(aiAgent.parameters.text, '={{$json.redactedText}}');

		// Verify each Arcjet node's static config parses cleanly when expressions are resolved
		for (const ajNode of arcjetNodes) {
			const resolved = {
				...ajNode.parameters,
				...(ajNode.parameters.options ?? {}),
				clientIp: '93.184.216.34',
				userAgent: 'Mozilla/5.0',
				email: 'customer@example.com',
				text: 'Contact me at alice@example.com',
				characteristicValue: 'user_123',
			};
			const parsed = parseGuardrailRequest(resolved);
			assert.equal(
				parsed.ok,
				true,
				`Workflow node "${ajNode.name}" failed boundary validation: ${JSON.stringify(parsed)}`,
			);
		}
	});
});
