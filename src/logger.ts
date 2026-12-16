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

/** "Name: message <- Cause: message <- ...", so the root cause is not lost. Capped at 5 links. */
export function describeError(error: unknown): string {
  const parts: string[] = [];
  for (let e: unknown = error; e !== undefined && parts.length < 5; e = (e as Error).cause) {
    parts.push(e instanceof Error ? `${e.name}: ${e.message}` : String(e));
    if (!(e instanceof Error)) break;
  }
  return parts.join(' <- ');
}
