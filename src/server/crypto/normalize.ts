/**
 * Domain & URL normalization and validation.
 * Never makes network requests to pasted domains.
 * Rejects credentials in URLs (user:pass@host) and invalid hostnames.
 */

const HOSTNAME_REGEX =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function normalizeDomain(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Domain cannot be empty');
  }

  // Reject whitespace inside domain/URL
  if (/\s/.test(trimmed)) {
    throw new Error('Invalid domain format');
  }

  // Reject explicit userinfo credentials before URL parsing as well
  if (trimmed.includes('@')) {
    throw new Error('Credentials in URL are not allowed');
  }

  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Invalid domain or URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http and https URLs are supported');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Credentials in URL are not allowed');
  }

  let hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (hostname.startsWith('www.')) {
    hostname = hostname.slice(4);
  }

  // Reject IP addresses or localhost / single-label hosts for blog domains
  if (!HOSTNAME_REGEX.test(hostname)) {
    throw new Error(`Invalid blog hostname: ${hostname || trimmed}`);
  }

  return hostname;
}

export function normalizeOptionalLoginUrl(rawUrl?: string | null): string | null {
  if (!rawUrl || !rawUrl.trim()) {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (trimmed.includes('@')) {
    throw new Error('Credentials in login URL are not allowed');
  }
  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Invalid login URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Login URL must use http or https');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credentials in login URL are not allowed');
  }

  return parsed.toString();
}

export interface BulkDomainParseResult {
  orderedUniqueDomains: string[];
  invalidEntries: Array<{ raw: string; reason: string }>;
}

export function parseBulkDomains(
  lines: string[],
  maxUnique = 100
): BulkDomainParseResult {
  const seen = new Set<string>();
  const orderedUniqueDomains: string[] = [];
  const invalidEntries: Array<{ raw: string; reason: string }> = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    try {
      const normalized = normalizeDomain(trimmed);
      if (!seen.has(normalized)) {
        seen.add(normalized);
        orderedUniqueDomains.push(normalized);
        if (orderedUniqueDomains.length > maxUnique) {
          throw new Error(`Maximum ${maxUnique} unique domains allowed per request`);
        }
      }
    } catch (err) {
      if (
        err instanceof Error &&
        err.message.includes('Maximum')
      ) {
        throw err;
      }
      invalidEntries.push({
        raw: trimmed,
        reason: err instanceof Error ? err.message : 'Invalid domain'
      });
    }
  }

  return { orderedUniqueDomains, invalidEntries };
}
