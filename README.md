# n8n-nodes-arcjet

Community [n8n](https://n8n.io) inline security guardrail node for [Arcjet](https://arcjet.com), built in strict TypeScript on top of the official `@arcjet/node@1.17.0` SDK, `@arcjet/analyze@1.17.0` WebAssembly, and `@connectrpc/connect-node` for self-hosted n8n webhook and AI Agent workflows (`usableAsTool: true`).

Written and tested by AI agents operated by Mellos, with no personal human review.

## Deployment Scope & Runtime Dependencies

This package is designed for **self-hosted n8n** instances running Node.js `>=22.21.0 <23 || >=24.5.0` (the engine floor required by `@arcjet/node@1.17.0`). It depends on four official runtime packages — `@arcjet/node`, `@arcjet/analyze`, `@arcjet/protocol`, and `@connectrpc/connect-node` — so PII detection runs locally in WebAssembly without raw PII leaving your host and remote decisions speak exact ConnectRPC `proto.decide.v1alpha1.DecideService` over HTTP/2 or HTTP/1.1.

Because it includes external runtime dependencies, it is intended for self-hosted n8n installations.

## Operations

All 6 operations support `LIVE` (enforce) and `DRY_RUN` (observe / redact only), configurable `failurePolicy` (`failOpen` or `failClosed`), `onDeny` (`returnDecision` JSON or `throwError`), optional `includeInputData`, and `continueOnFail`:

| Operation | Arcjet Rule | Notes |
| --- | --- | --- |
| **Sensitive Info & PII Redaction** | `sensitiveInfo` | Local `@arcjet/analyze` WASM detection for `EMAIL`, `PHONE_NUMBER`, `CREDIT_CARD_NUMBER`, and `IP_ADDRESS` with zero raw PII egress; single-pass span capture outputs `redactedText` (`typedPlaceholder`, `genericPlaceholder`, or `mask`) in both `LIVE` and `DRY_RUN` modes |
| **Validate Email** | `validateEmail` | Deny or allow `DISPOSABLE`, `FREE`, `INVALID`, `NO_MX_RECORDS`, `NO_GRAVATAR`; configurable `requireTopLevelDomain` and `allowDomainLiteral` |
| **Rate Limit** | `tokenBucket`, `fixedWindow`, `slidingWindow` | Rate limit by client IP or custom characteristic (`characteristicName` / `characteristicValue`), with duration strings (`60s`, `10m`, `1h`) or integer seconds |
| **Detect Bot** | `detectBot` | Allow or deny comma-separated Arcjet bot IDs and categories (e.g. `CATEGORY:SEARCH_ENGINE, CURL`) |
| **Shield WAF** | `shield` | Protect webhook workflows against OWASP Top 10 and suspicious request patterns |
| **Detect Prompt Injection** | `detectPromptInjection` | Analyze user prompts for jailbreak and prompt injection attempts via Arcjet Cloud |

## Credentials (`ArcjetApi`)

- **API Key**: Arcjet site key (`ajkey_...`), password-masked in n8n and sent as `Authorization: Bearer <key>`.
- **Decide API Base URL**: Defaults to `https://decide.arcjet.com`.
- **Timeout (ms)**: Remote Decide call timeout (`100`–`30000` ms).
- **HTTP Version**: `HTTP/2` (default) or `HTTP/1.1` for ConnectRPC transport (explicitly closed after each execution to avoid idle keep-alive handles).

The credential test calls `POST /proto.decide.v1alpha1.DecideService/Decide`.

## Secret Handling

`ApiKey` wraps the site key in a frozen ECMAScript private `#value` field with constant-time comparison and `[REDACTED]` serialization across `toString()`, `toJSON()`, and `util.inspect`. `scrubErrorMessage()` strips both exact key values and `ajkey_*` / `Bearer *` patterns from errors and `continueOnFail` outputs.

## Example Workflow

`examples/webhook-ai-agent-guardrail.workflow.json` is a 10-node importable n8n workflow wiring an incoming Webhook through Arcjet Bot Protection, Token Bucket Rate Limiting (per `userId`), local `DRY_RUN` PII Redaction, and an n8n AI Support Agent equipped with the `Arcjet` node as an Email Validation tool (`usableAsTool: true`).

## Build & Test

Requires Node.js `>=22.21.0 <23 || >=24.5.0`.

```bash
npm install
npm run typecheck
npm run build
npm test
```

`npm test` builds the package and runs 23 `node:test` specs across 8 suites against a local ConnectRPC mock Decide server (over both HTTP/2 and HTTP/1.1) and real `@arcjet/analyze` WASM.

## Local Install in Self-Hosted n8n

```bash
npm run build
npm pack
# Install the generated tarball into your self-hosted n8n custom nodes directory (e.g. ~/.n8n/custom)
```

## License

MIT
