import { Fault, retrySeconds } from './core.mjs';

// This marker means the provider's backoff is already enforced by this gateway.
// It never comes from an inbound client header and is never a routing instruction.
export const BACKOFF_HEADER = 'X-Gateway-Backoff';
export const BACKOFF_MARKER = 'provider-cooldown-v1';
export const UNAVAILABLE_MARKER = 'pool-unavailable-v1';

export function limitKind(error) {
  const s = [error?.reason, error?.status, error?.code, error?.message]
    .filter(v => typeof v === 'string').map(v => v.slice(0, 2048)).join(' ').toLowerCase();
  if (/concurrency[_ -]limit|too many concurrent|maximum concurrent|concurrent requests? limit/.test(s)) return 'concurrency';
  if (/tokens? per minute|tokens_per_minute|\btpm[_ -]limit/.test(s)) return 'tokens_per_minute';
  if (/requests? per minute|requests_per_minute|\brpm[_ -]limit/.test(s)) return 'requests_per_minute';
  if (/(daily|weekly|monthly)[_ -]quota|insufficient[_ -](credit|quota)|credit balance exhausted/.test(s)) return 'quota';
  return 'unspecified';
}

export function providerBackoff(retry, kind = 'unspecified') {
  const seconds = retrySeconds(retry);
  return Object.assign(new Fault(429, 'provider_cooldown', `上游限流，请在 ${seconds} 秒后重试。`, seconds), { limitKind: kind });
}

export function googleBackoff(fault) {
  const seconds = fault.retryAfter;
  return { error: { code: 429, status: 'RESOURCE_EXHAUSTED', message: fault.message,
    details: [{ '@type': 'type.googleapis.com/google.rpc.RetryInfo', retryDelay: `${seconds}s` }] } };
}
