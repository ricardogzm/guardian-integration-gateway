/**
 * Minimal structured logger: one JSON object per line on stdout/stderr.
 *
 * Rule for callers: never pass message text (original or redacted) in
 * `fields`. Logs ship to places with weaker controls than the audit log.
 */

export type LogFields = Record<string, unknown>;

export interface Logger {
  info(event: string, fields?: LogFields): void;
  warn(event: string, fields?: LogFields): void;
  error(event: string, fields?: LogFields): void;
}

export function createLogger(options: { silent?: boolean } = {}): Logger {
  const write = (level: string, event: string, fields: LogFields = {}) => {
    if (options.silent) return;
    const line = JSON.stringify({ time: new Date().toISOString(), level, event, ...fields });
    if (level === 'info') process.stdout.write(`${line}\n`);
    else process.stderr.write(`${line}\n`);
  };
  return {
    info: (event, fields) => write('info', event, fields),
    warn: (event, fields) => write('warn', event, fields),
    error: (event, fields) => write('error', event, fields),
  };
}
