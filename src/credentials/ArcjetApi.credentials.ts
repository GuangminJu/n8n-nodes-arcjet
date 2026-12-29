import type {
	IAuthenticateGeneric,
	ICredentialTestRequest,
	ICredentialType,
	INodeProperties,
} from 'n8n-workflow';
import { DEFAULT_DECIDE_BASE_URL, DEFAULT_TIMEOUT_MS } from '../domain/primitives';

export class ArcjetApi implements ICredentialType {
	name = 'arcjetApi';

	displayName = 'Arcjet API';

	documentationUrl = 'https://docs.arcjet.com';

	properties: INodeProperties[] = [
		{
			displayName: 'API Key',
			name: 'apiKey',
			type: 'string',
			typeOptions: {
				password: true,
			},
			default: '',
			required: true,
			placeholder: 'ajkey_...',
			description: 'Arcjet site key from the Arcjet dashboard',
		},
		{
			displayName: 'Decide API Base URL',
			name: 'baseUrl',
			type: 'string',
			default: DEFAULT_DECIDE_BASE_URL,
			description:
				'Base URL for the Arcjet Decide API (defaults to https://decide.arcjet.com)',
		},
		{
			displayName: 'Timeout (ms)',
			name: 'timeoutMs',
			type: 'number',
			default: DEFAULT_TIMEOUT_MS,
			typeOptions: {
				minValue: 100,
				maxValue: 30000,
			},
			description: 'Timeout in milliseconds for remote Decide API calls (100 to 30000)',
		},
		{
			displayName: 'HTTP Version',
			name: 'httpVersion',
			type: 'options',
			default: '2',
			options: [
				{
					name: 'HTTP/2 (Default)',
					value: '2',
				},
				{
					name: 'HTTP/1.1',
					value: '1.1',
				},
			],
			description: 'HTTP protocol version used for ConnectRPC Decide API requests',
		},
	];

	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: {
			headers: {
				Authorization: '=Bearer {{$credentials.apiKey}}',
			},
		},
	};

	test: ICredentialTestRequest = {
		request: {
			baseURL: '={{$credentials.baseUrl || "https://decide.arcjet.com"}}',
			url: '/proto.decide.v1alpha1.DecideService/Decide',
			method: 'POST',
			headers: {
				'Content-Type': 'application/json',
			},
			body: {
				sdkStack: 'SDK_STACK_NODEJS',
				sdkVersion: '1.17.0',
				details: {
					ip: '127.0.0.1',
					method: 'GET',
					protocol: 'http:',
					host: 'n8n.local',
					path: '/',
				},
				rules: [],
			},
		},
	};
}
