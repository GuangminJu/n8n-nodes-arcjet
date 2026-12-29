import * as http from 'node:http';
import * as https from 'node:https';
import type { ArcjetConfig } from '../domain/guardrailRequest';
import { loadArcjetSdk, type ArcjetProtocolClient } from './arcjetLoader';

const ARCJET_SDK_VERSION = '1.17.0';

export interface ArcjetRemoteHandle {
	readonly client: ArcjetProtocolClient;
	close(): void;
}

export async function createArcjetRemoteHandle(
	config: ArcjetConfig,
): Promise<ArcjetRemoteHandle> {
	const sdk = await loadArcjetSdk();
	const baseUrl = config.baseUrl.value;
	const timeout = config.timeoutMs.value;

	if (config.httpVersion === '1.1') {
		const isHttps = baseUrl.startsWith('https://');
		const agent = isHttps
			? new https.Agent({ keepAlive: true })
			: new http.Agent({ keepAlive: true });
		const transport = sdk.createConnectTransport({
			baseUrl,
			httpVersion: '1.1',
			nodeOptions: { agent },
		});
		const client = sdk.createProtocolClient({
			transport,
			baseUrl,
			timeout,
			sdkStack: 'NODEJS',
			sdkVersion: ARCJET_SDK_VERSION,
		});
		return Object.freeze({
			client,
			close(): void {
				agent.destroy();
			},
		});
	}

	const sessionManager = new sdk.Http2SessionManager(baseUrl, {
		idleConnectionTimeoutMs: 30_000,
	});
	const transport = sdk.createConnectTransport({
		baseUrl,
		httpVersion: '2',
		sessionManager,
	});
	const client = sdk.createProtocolClient({
		transport,
		baseUrl,
		timeout,
		sdkStack: 'NODEJS',
		sdkVersion: ARCJET_SDK_VERSION,
	});

	return Object.freeze({
		client,
		close(): void {
			sessionManager.abort();
		},
	});
}
