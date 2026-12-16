import { createApp } from './app.ts';
import { JsonFileAuditLog } from './auditLog.ts';
import { CircuitBreaker } from './circuitBreaker.ts';
import { loadConfig } from './config.ts';
import { FieldCipher } from './fieldCipher.ts';
import { InquiryService } from './inquiryService.ts';
import { createLogger } from './logger.ts';
import { AiServiceError, MockAiClient } from './mockAiClient.ts';

const logger = createLogger();

let config;
try {
  config = loadConfig();
} catch (error) {
  logger.error('startup_failed', { error: (error as Error).message });
  process.exit(1);
}

const breaker = new CircuitBreaker({
  failureThreshold: config.CIRCUIT_FAILURE_THRESHOLD,
  resetTimeoutMs: config.CIRCUIT_RESET_TIMEOUT_MS,
  // Only the AI failing counts. A bug in our own code is a 500, not an outage.
  isFailure: (error) => error instanceof AiServiceError,
  onStateChange: (from, to) => logger.warn('circuit_state_changed', { from, to }),
});

const ai = new MockAiClient({
  mode: config.MOCK_AI_MODE,
  delayMs: config.MOCK_AI_DELAY_MS,
  failureRate: config.MOCK_AI_FAILURE_RATE,
});

const cipher = FieldCipher.fromBase64(config.AUDIT_ENCRYPTION_KEY);

const service = new InquiryService({
  ai,
  breaker,
  cipher,
  auditLog: new JsonFileAuditLog(config.AUDIT_LOG_PATH),
  logger,
  aiTimeoutMs: config.AI_TIMEOUT_MS,
});

const app = createApp({
  service,
  breaker,
  logger,
  maxMessageLength: config.MAX_MESSAGE_LENGTH,
  mockControls: config.ENABLE_MOCK_CONTROLS ? ai : undefined,
});

const server = app.listen(config.PORT, () => {
  logger.info('server_started', {
    port: config.PORT,
    auditKeyId: cipher.keyId,
    mockAiMode: ai.mode,
    mockControls: config.ENABLE_MOCK_CONTROLS,
  });
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    logger.info('shutting_down', { signal });
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 10_000).unref();
  });
}
