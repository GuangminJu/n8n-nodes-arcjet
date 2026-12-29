import {
	NodeConnectionTypes,
	NodeOperationError,
	type IDataObject,
	type IExecuteFunctions,
	type INodeExecutionData,
	type INodeType,
	type INodeTypeDescription,
} from 'n8n-workflow';
import { parseArcjetConfig, type RawArcjetCredentials } from '../../boundary/configParser';
import { parseGuardrailRequest, type RawGuardrailInput } from '../../boundary/requestParser';
import { scrubErrorMessage } from '../../core/secretScrubber';
import { createArcjetRemoteHandle } from '../../runtime/arcjetTransport';
import { evaluateGuardrail } from '../../runtime/guardrailEvaluator';
import { arcjetNodeProperties } from './arcjetProperties';

interface NodeAdditionalOptions {
	failurePolicy?: unknown;
	onDeny?: unknown;
	includeInputData?: unknown;
	method?: unknown;
	host?: unknown;
	path?: unknown;
}

function readRawGuardrailInput(context: IExecuteFunctions, itemIndex: number): RawGuardrailInput {
	const operation = context.getNodeParameter('operation', itemIndex) as string;
	const mode = context.getNodeParameter('mode', itemIndex, 'LIVE');
	const clientIp = context.getNodeParameter('clientIp', itemIndex, '127.0.0.1');
	const userAgent = context.getNodeParameter('userAgent', itemIndex, '');
	const options = context.getNodeParameter('options', itemIndex, {}) as NodeAdditionalOptions;

	const base: Record<string, unknown> = {
		operation,
		mode,
		clientIp,
		userAgent,
		failurePolicy: options.failurePolicy,
		onDeny: options.onDeny,
		includeInputData: options.includeInputData,
		method: options.method,
		host: options.host,
		path: options.path,
	};

	switch (operation) {
		case 'validateEmail':
			base.email = context.getNodeParameter('email', itemIndex, '');
			base.emailPolicy = context.getNodeParameter('emailPolicy', itemIndex, 'deny');
			base.emailTypes = context.getNodeParameter('emailTypes', itemIndex, []);
			base.requireTopLevelDomain = context.getNodeParameter(
				'requireTopLevelDomain',
				itemIndex,
				true,
			);
			base.allowDomainLiteral = context.getNodeParameter('allowDomainLiteral', itemIndex, false);
			break;

		case 'rateLimit': {
			const rateLimitAlgorithm = context.getNodeParameter(
				'rateLimitAlgorithm',
				itemIndex,
				'TOKEN_BUCKET',
			);
			base.rateLimitAlgorithm = rateLimitAlgorithm;
			base.characteristicName = context.getNodeParameter('characteristicName', itemIndex, '');
			base.characteristicValue = context.getNodeParameter('characteristicValue', itemIndex, '');
			if (rateLimitAlgorithm === 'TOKEN_BUCKET') {
				base.refillRate = context.getNodeParameter('refillRate', itemIndex, 5);
				base.interval = context.getNodeParameter('interval', itemIndex, '60s');
				base.capacity = context.getNodeParameter('capacity', itemIndex, 10);
				base.requested = context.getNodeParameter('requested', itemIndex, 1);
			} else if (rateLimitAlgorithm === 'FIXED_WINDOW') {
				base.window = context.getNodeParameter('window', itemIndex, '60s');
				base.max = context.getNodeParameter('max', itemIndex, 60);
			} else if (rateLimitAlgorithm === 'SLIDING_WINDOW') {
				base.interval = context.getNodeParameter('interval', itemIndex, '60s');
				base.max = context.getNodeParameter('max', itemIndex, 60);
			}
			break;
		}

		case 'detectBot':
			base.botPolicy = context.getNodeParameter('botPolicy', itemIndex, 'allow');
			base.bots = context.getNodeParameter('bots', itemIndex, '');
			break;

		case 'sensitiveInfo':
			base.text = context.getNodeParameter('text', itemIndex, '');
			base.sensitiveInfoPolicy = context.getNodeParameter('sensitiveInfoPolicy', itemIndex, 'deny');
			base.sensitiveInfoEntities = context.getNodeParameter('sensitiveInfoEntities', itemIndex, []);
			base.redact = context.getNodeParameter('redact', itemIndex, true);
			if (base.redact !== false) {
				base.redactionStyle = context.getNodeParameter(
					'redactionStyle',
					itemIndex,
					'typedPlaceholder',
				);
			}
			break;

		case 'detectPromptInjection':
			base.promptMessage = context.getNodeParameter('promptMessage', itemIndex, '');
			break;

		case 'shield':
			break;
	}

	return base as RawGuardrailInput;
}

export class Arcjet implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'Arcjet',
		name: 'arcjet',
		icon: 'file:arcjet.svg',
		group: ['transform'],
		version: 1,
		subtitle: '={{$parameter["operation"] + " (" + $parameter["mode"] + ")"}}',
		description:
			'Inline security guardrail for webhooks and AI agents — email validation, rate limiting, bot protection, PII redaction, Shield WAF, and prompt injection detection',
		defaults: {
			name: 'Arcjet',
		},
		usableAsTool: true,
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		credentials: [
			{
				name: 'arcjetApi',
				required: true,
			},
		],
		properties: arcjetNodeProperties,
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const rawCredentials = (await this.getCredentials('arcjetApi')) as RawArcjetCredentials;
		const parsedConfig = parseArcjetConfig(rawCredentials);
		if (!parsedConfig.ok) {
			throw new NodeOperationError(
				this.getNode(),
				`Invalid Arcjet credentials (${parsedConfig.error.code}): ${parsedConfig.error.message}`,
			);
		}

		const config = parsedConfig.value;
		const items = this.getInputData();
		const returnData: INodeExecutionData[] = [];
		const remoteHandle = await createArcjetRemoteHandle(config);

		try {
			for (let itemIndex = 0; itemIndex < items.length; itemIndex++) {
				const rawInput = readRawGuardrailInput(this, itemIndex);
				const parsedRequest = parseGuardrailRequest(rawInput);

				if (!parsedRequest.ok) {
					const safeMessage = scrubErrorMessage(
						`Invalid Arcjet input (${parsedRequest.error.code} on ${parsedRequest.error.field}): ${parsedRequest.error.message}`,
						config.apiKey,
					);
					if (this.continueOnFail()) {
						returnData.push({
							json: {
								allowed: false,
								denied: true,
								conclusion: 'ERROR',
								action: 'error',
								errorCode: parsedRequest.error.code,
								error: safeMessage,
							},
							pairedItem: { item: itemIndex },
						});
						continue;
					}
					throw new NodeOperationError(this.getNode(), safeMessage, { itemIndex });
				}

				const request = parsedRequest.value;
				const outcome = await evaluateGuardrail(request, config, remoteHandle);

				if (outcome.denied && request.execution.onDeny === 'throwError') {
					const denyMessage = scrubErrorMessage(
						`Arcjet denied request (operation=${outcome.operation}, conclusion=${outcome.conclusion}, reason=${outcome.reason.type})`,
						config.apiKey,
					);
					if (this.continueOnFail()) {
						returnData.push({
							json: {
								...(outcome as unknown as IDataObject),
								error: denyMessage,
							},
							pairedItem: { item: itemIndex },
						});
						continue;
					}
					throw new NodeOperationError(this.getNode(), denyMessage, { itemIndex });
				}

				const outputJson: IDataObject = {
					...(outcome as unknown as IDataObject),
				};
				if (request.execution.includeInputData) {
					const currentItem = items[itemIndex];
					if (currentItem !== undefined) {
						outputJson.input = currentItem.json;
					}
				}

				returnData.push({
					json: outputJson,
					pairedItem: { item: itemIndex },
				});
			}
		} catch (error) {
			if (error instanceof NodeOperationError) {
				throw error;
			}
			const safeMessage = scrubErrorMessage(error, config.apiKey);
			throw new NodeOperationError(this.getNode(), safeMessage);
		} finally {
			remoteHandle.close();
		}

		return [returnData];
	}
}
