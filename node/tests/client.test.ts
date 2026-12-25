import { describe, expect, test, vi } from 'vitest';

import { DomScan, DomScanAPIError, VERSION } from '../src/index.js';

function jsonResponse(body: unknown, init: ResponseInit = {}): Response {
  return new Response(JSON.stringify(body), {
    status: init.status || 200,
    headers: {
      'content-type': 'application/json',
      ...(init.headers || {}),
    },
  });
}

describe('DomScan Node SDK', () => {
  test('serializes query parameters and authentication headers', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse({ results: [] }));
    const client = new DomScan({
      apiKey: 'dsk_test',
      fetch: fetchMock,
      baseUrl: 'https://domscan.net/',
    });

    await client.availability.checkDomainAvailability({
      name: 'launch',
      tlds: 'com,io,ai',
      prefer_cache: true,
    });

    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe(
      'https://domscan.net/v1/status?name=launch&tlds=com%2Cio%2Cai&prefer_cache=true'
    );
    const headers = new Headers(init?.headers);
    expect(headers.get('authorization')).toBe('Bearer dsk_test');
    expect(headers.get('x-domscan-sdk')).toBe(`domscan-node/${VERSION}`);
  });

  test('exposes newly generated API operations', () => {
    const client = new DomScan({ fetch: vi.fn<typeof fetch>() });

    expect(client.domain.getDomainPopularity).toBeTypeOf('function');
    expect(client.intelligence.createTechScanJob).toBeTypeOf('function');
    expect(client.meta.createApiBatch).toBeTypeOf('function');
  });

  test('parses problem JSON and preserves structured API errors', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: 'INSUFFICIENT_CREDITS', message: 'Need more credits' } }),
        {
          status: 402,
          headers: {
            'content-type': 'application/problem+json',
            'x-request-id': 'req_123',
          },
        }
      )
    );
    const client = new DomScan({ apiKey: 'dsk_test', fetch: fetchMock });

    await expect(client.domain.getDomainValue({ domain: 'example.com' })).rejects.toMatchObject({
      status: 402,
      code: 'INSUFFICIENT_CREDITS',
      requestId: 'req_123',
    });
  });

  test('accepts an empty successful response', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(null, { status: 204, headers: { 'content-type': 'application/json' } })
    );
    const client = new DomScan({ fetch: fetchMock });

    await expect(client.meta.getPricingInfo()).resolves.toBe('');
  });

  test('reports request timeouts as SDK errors', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(
      (_input, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        })
    );
    const client = new DomScan({ fetch: fetchMock, timeout: 5, maxRetries: 0 });

    await expect(client.meta.getPricingInfo()).rejects.toEqual(
      expect.objectContaining<Partial<DomScanAPIError>>({ status: 0, code: 'SDK_TIMEOUT' })
    );
  });

  test('distinguishes caller cancellation from a timeout', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(
      (_input, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        })
    );
    const client = new DomScan({ fetch: fetchMock, timeout: 1_000 });
    const controller = new AbortController();
    const request = client.meta.getPricingInfo({}, { signal: controller.signal });
    controller.abort();

    await expect(request).rejects.toMatchObject({
      status: 0,
      code: 'SDK_ABORTED',
      message: 'Request aborted',
    });
  });

  test('rejects path traversal and empty path parameters before sending requests', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse({ tld: 'co.uk' }));
    const client = new DomScan({ apiKey: 'dsk_test', fetch: fetchMock, maxRetries: 0 });

    for (const malicious of ['', '.', '..', '../credits', 'com\\credits', 'com\r\nX-Injected: 1']) {
      await expect(client.domain.getTldDetail({ tld: malicious })).rejects.toThrow(
        /Invalid path parameter: tld/
      );
    }

    expect(fetchMock).not.toHaveBeenCalled();

    await client.domain.getTldDetail({ tld: 'co.uk' });
    expect(String(fetchMock.mock.calls[0][0])).toBe('https://domscan.net/v1/tlds/co.uk');
  });

  test('validates baseUrl scheme and strips multiple trailing slashes', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse({ results: [] }));
    expect(() => new DomScan({ baseUrl: 'file:///etc/passwd', fetch: fetchMock })).toThrow(
      /baseUrl/i
    );
    expect(() => new DomScan({ baseUrl: 'not-a-url', fetch: fetchMock })).toThrow(/baseUrl/i);

    const client = new DomScan({
      apiKey: 'dsk_test',
      baseUrl: 'https://domscan.net///',
      fetch: fetchMock,
      maxRetries: 0,
    });
    await client.meta.getPricingInfo();
    const [url] = fetchMock.mock.calls[0];
    expect(String(url)).toBe('https://domscan.net/v1/pricing');
  });

  test('rejects non-positive or NaN timeout values', () => {
    const fetchMock = vi.fn<typeof fetch>();
    expect(() => new DomScan({ fetch: fetchMock, timeout: 0 })).toThrow(/timeout/i);
    expect(() => new DomScan({ fetch: fetchMock, timeout: -10 })).toThrow(/timeout/i);
    expect(() => new DomScan({ fetch: fetchMock, timeout: Number.NaN })).toThrow(/timeout/i);
  });

  test('wraps caller cancellation during network-error retry backoff in DomScanAPIError', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockRejectedValue(new TypeError('connection reset'));
    const client = new DomScan({ fetch: fetchMock, timeout: 1_000, maxRetries: 2 });
    const controller = new AbortController();

    const request = client.meta.getPricingInfo({}, { signal: controller.signal });
    // Let the first attempt fail and enter the retry backoff wait
    await new Promise((resolve) => setTimeout(resolve, 20));
    controller.abort(new DOMException('User cancelled', 'AbortError'));

    await expect(request).rejects.toBeInstanceOf(DomScanAPIError);
    await expect(request).rejects.toMatchObject({
      status: 0,
      code: 'SDK_ABORTED',
      type: 'request_error',
      retryable: false,
    });
  });

  test('parses Retry-After strictly, sanitizes negative/NaN retry_after, and handles mixed-case JSON and invalid response time', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: {
              type: 'rate_limit_error',
              code: 'RATE_LIMITED',
              message: 'Slow down',
              retry_after: -5,
            },
          }),
          {
            status: 429,
            headers: {
              'Content-Type': 'Application/Problem+JSON; charset=utf-8',
              'Retry-After': '10abc',
            },
          }
        )
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: {
            'Content-Type': 'Application/JSON',
            'X-Response-Time': 'invalid',
          },
        })
      );

    const client = new DomScan({ apiKey: 'dsk_test', fetch: fetchMock, maxRetries: 0 });

    await expect(client.domain.getDomainValue({ domain: 'example.com' })).rejects.toMatchObject({
      code: 'RATE_LIMITED',
      message: 'Slow down',
      retryAfter: undefined,
    });

    const full = await client.meta.getPricingInfo({}, { withResponse: true });
    expect(full.data).toEqual({ ok: true });
    expect(full.meta.responseTimeMs).toBeUndefined();
  });
});
