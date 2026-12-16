import express, { type ErrorRequestHandler, type Request, type Response } from 'express';
import helmet from 'helmet';
import { z } from 'zod';
import type { CircuitBreaker } from './circuitBreaker.ts';
import type { InquiryResult, InquiryService } from './inquiryService.ts';
import type { Logger } from './logger.ts';
import { MOCK_AI_MODES, type MockAiClient } from './mockAiClient.ts';
import { normalizeForMatching, sanitize } from './sanitizer.ts';

export interface AppDeps {
  service: InquiryService;
  breaker: CircuitBreaker;
  logger: Logger;
  maxMessageLength: number;
  /** When set, POST /__mock/ai-mode can switch this client's mode. Demo only. */
  mockControls?: MockAiClient | undefined;
}

const STATUS_BY_OUTCOME: Record<InquiryResult['outcome'], number> = {
  success: 200,
  upstream_error: 502,
  circuit_open: 503,
};

export function createApp(deps: AppDeps) {
  const { service, breaker, logger, maxMessageLength, mockControls } = deps;

  const InquirySchema = z.strictObject({
    // An opaque id. The narrow charset rules out log injection and emails;
    // the sanitize check rules out an SSN or card number used as an id.
    // userId is stored and logged in plaintext, so it must not be PII.
    userId: z
      .string()
      .regex(/^[A-Za-z0-9_.:-]{1,128}$/, 'userId must be 1-128 characters: letters, digits, _ . : -')
      .refine((id) => sanitize(id).sanitized === id, 'userId must not contain PII'),
    message: z
      .string()
      .min(1, 'message must not be empty')
      .max(maxMessageLength, `message must be at most ${maxMessageLength} characters`)
      // NFKC can expand one character into up to 18 ("\uFDFA"). Check the
      // length the AI and the audit log will actually get.
      .refine(
        (m) => normalizeForMatching(m).length <= maxMessageLength,
        `message must be at most ${maxMessageLength} characters after Unicode normalization`,
      ),
  });

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', false);
  app.use(helmet());
  app.use(express.json({ limit: '32kb', strict: true }));

  app.post('/secure-inquiry', async (req: Request, res: Response) => {
    const parsed = InquirySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'invalid_request',
        details: parsed.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      });
      return;
    }

    const result = await service.handle(parsed.data);

    res.status(STATUS_BY_OUTCOME[result.outcome]);
    res.set('X-Request-Id', result.requestId);
    if (result.outcome === 'circuit_open') {
      res.set('Retry-After', String(Math.max(1, Math.ceil(result.retryAfterMs / 1000))));
    }
    res.json(result);
  });

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', circuit: breaker.snapshot(), mockAiMode: mockControls?.mode });
  });

  if (mockControls) {
    const ModeSchema = z.strictObject({ mode: z.enum(MOCK_AI_MODES) });
    app.post('/__mock/ai-mode', (req, res) => {
      const parsed = ModeSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'invalid_request', allowed: MOCK_AI_MODES });
        return;
      }
      mockControls.mode = parsed.data.mode;
      logger.info('mock_ai_mode_changed', { mode: parsed.data.mode });
      res.json({ mode: mockControls.mode });
    });
  }

  app.use((_req, res) => {
    res.status(404).json({ error: 'not_found' });
  });

  const errorHandler: ErrorRequestHandler = (err, _req, res, next) => {
    // Response already started: only Express can clean up (it closes the socket).
    if (res.headersSent) {
      next(err);
      return;
    }
    // body-parser errors carry a 4xx status: bad JSON, body too large, etc.
    const status = typeof err?.status === 'number' && err.status >= 400 && err.status < 500 ? err.status : 500;
    if (status === 500) {
      // Log the error type and message only. Never the request body.
      logger.error('unhandled_error', { error: err instanceof Error ? `${err.name}: ${err.message}` : 'unknown' });
      res.status(500).json({ error: 'internal_error' });
      return;
    }
    res.status(status).json({ error: err.type ?? 'bad_request' });
  };
  app.use(errorHandler);

  return app;
}
