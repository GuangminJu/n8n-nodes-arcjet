import type {
	ArcjetDecision,
	ArcjetLogger,
	ArcjetNode,
	ArcjetNodeRequest,
	ArcjetOptions,
	ArcjetRule,
	BotOptions,
	createRemoteClient,
	DetectPromptInjectionOptions,
	EmailOptions,
	FixedWindowRateLimitOptions,
	Primitive,
	Product,
	SensitiveInfoBackend,
	SensitiveInfoOptions,
	ShieldOptions,
	SlidingWindowRateLimitOptions,
	TokenBucketRateLimitOptions,
} from '@arcjet/node';
import type { detectSensitiveInfo as DetectSensitiveInfoFn } from '@arcjet/analyze';
import type {
	createConnectTransport as CreateConnectTransportFn,
	Http2SessionManager as Http2SessionManagerCtor,
} from '@connectrpc/connect-node';

export type ArcjetProtocolClient = ReturnType<typeof createRemoteClient>;
export type ConnectTransport = ReturnType<typeof CreateConnectTransportFn>;

export interface ProtocolClientOptions {
	readonly transport: ConnectTransport;
	readonly baseUrl: string;
	readonly timeout: number;
	readonly sdkStack: 'NODEJS';
	readonly sdkVersion: string;
}

export interface LoadedArcjetSdk {
	readonly arcjet: <
		const Rules extends (Primitive | Product)[],
		const Characteristics extends readonly string[],
	>(
		options: ArcjetOptions<Rules, Characteristics>,
	) => ArcjetNode<Record<string, unknown>>;
	readonly validateEmail: (options: EmailOptions) => [ArcjetRule<Record<string, unknown>>];
	readonly tokenBucket: <const Characteristics extends readonly string[] = []>(
		options: TokenBucketRateLimitOptions<Characteristics>,
	) => [ArcjetRule<Record<string, unknown>>];
	readonly fixedWindow: <const Characteristics extends readonly string[] = []>(
		options: FixedWindowRateLimitOptions<Characteristics>,
	) => [ArcjetRule<Record<string, unknown>>];
	readonly slidingWindow: <const Characteristics extends readonly string[] = []>(
		options: SlidingWindowRateLimitOptions<Characteristics>,
	) => [ArcjetRule<Record<string, unknown>>];
	readonly detectBot: (options: BotOptions) => [ArcjetRule<Record<string, unknown>>];
	readonly sensitiveInfo: (options: SensitiveInfoOptions) => [ArcjetRule<Record<string, unknown>>];
	readonly shield: (options: ShieldOptions) => [ArcjetRule<Record<string, unknown>>];
	readonly detectPromptInjection: (
		options?: DetectPromptInjectionOptions,
	) => [ArcjetRule<Record<string, unknown>>];
	readonly detectSensitiveInfo: typeof DetectSensitiveInfoFn;
	readonly createProtocolClient: (options: ProtocolClientOptions) => ArcjetProtocolClient;
	readonly createConnectTransport: typeof CreateConnectTransportFn;
	readonly Http2SessionManager: typeof Http2SessionManagerCtor;
}

export type { ArcjetDecision, ArcjetLogger, ArcjetNodeRequest, SensitiveInfoBackend };

// TypeScript CommonJS emit rewrites `import()` to `require()`, which fails for
// ESM packages using top-level await. This single loader boundary preserves native ESM import.
const nativeDynamicImport = new Function(
	'specifier',
	'return import(specifier);',
) as <T>(specifier: string) => Promise<T>;

let cachedSdkPromise: Promise<LoadedArcjetSdk> | undefined;

export function loadArcjetSdk(): Promise<LoadedArcjetSdk> {
	if (cachedSdkPromise === undefined) {
		cachedSdkPromise = Promise.all([
			nativeDynamicImport<Record<string, unknown>>('@arcjet/node'),
			nativeDynamicImport<Record<string, unknown>>('@arcjet/analyze'),
			nativeDynamicImport<Record<string, unknown>>('@arcjet/protocol/client.js'),
			nativeDynamicImport<Record<string, unknown>>('@connectrpc/connect-node'),
		]).then(([nodeMod, analyzeMod, protocolClientMod, connectNodeMod]) =>
			Object.freeze({
				arcjet: nodeMod.default as LoadedArcjetSdk['arcjet'],
				validateEmail: nodeMod.validateEmail as LoadedArcjetSdk['validateEmail'],
				tokenBucket: nodeMod.tokenBucket as LoadedArcjetSdk['tokenBucket'],
				fixedWindow: nodeMod.fixedWindow as LoadedArcjetSdk['fixedWindow'],
				slidingWindow: nodeMod.slidingWindow as LoadedArcjetSdk['slidingWindow'],
				detectBot: nodeMod.detectBot as LoadedArcjetSdk['detectBot'],
				sensitiveInfo: nodeMod.sensitiveInfo as LoadedArcjetSdk['sensitiveInfo'],
				shield: nodeMod.shield as LoadedArcjetSdk['shield'],
				detectPromptInjection:
					nodeMod.detectPromptInjection as LoadedArcjetSdk['detectPromptInjection'],
				detectSensitiveInfo:
					analyzeMod.detectSensitiveInfo as LoadedArcjetSdk['detectSensitiveInfo'],
				createProtocolClient:
					protocolClientMod.createClient as LoadedArcjetSdk['createProtocolClient'],
				createConnectTransport:
					connectNodeMod.createConnectTransport as LoadedArcjetSdk['createConnectTransport'],
				Http2SessionManager:
					connectNodeMod.Http2SessionManager as LoadedArcjetSdk['Http2SessionManager'],
			}),
		);
	}
	return cachedSdkPromise;
}
