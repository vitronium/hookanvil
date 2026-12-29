import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CaptureInboxView } from '../components/CaptureInboxView';
import { DeliveryInspector } from '../components/DeliveryInspector';
import {
  makeMockDeliveries,
  makeMockInboxSummary,
  makeMockXssInboxDetail,
  XSS_PAYLOAD,
} from './fixtures';

describe('SEC-08 Stored XSS Prevention (Escaped Text Rendering Only)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders malicious <script> and <img onerror> payloads in CaptureInboxView strictly as inert text', async () => {
    const summary = makeMockInboxSummary('cap_xss_01', 'xss_check');
    const detail = makeMockXssInboxDetail();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.startsWith('/api/inbox/cap_xss_01')) {
        return new Response(JSON.stringify({ capture: detail }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({
          channels: [
            {
              channel: 'xss_check',
              count: 1,
              latestReceivedAt: summary.receivedAt,
            },
          ],
          captures: [summary],
          total: 1,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    const { container } = render(
      <CaptureInboxView onPromoteToComposer={vi.fn()} />
    );

    await waitFor(() => {
      expect(screen.getByTestId('inbox-detail-headers')).toBeInTheDocument();
      expect(screen.getByTestId('inbox-detail-body')).toBeInTheDocument();
    });

    // Zero injected <script> or <img> DOM elements anywhere!
    expect(container.querySelectorAll('script')).toHaveLength(0);
    expect(container.querySelectorAll('img')).toHaveLength(0);
    expect(container.querySelectorAll('iframe')).toHaveLength(0);

    // Payload is preserved literally as harmless escaped text
    expect(screen.getByTestId('inbox-detail-headers')).toHaveTextContent(
      XSS_PAYLOAD
    );
    expect(screen.getByTestId('inbox-detail-body')).toHaveTextContent(
      XSS_PAYLOAD
    );
  });

  it('renders hostile target HTML error responses in DeliveryInspector strictly as inert text', () => {
    const baseDelivery = makeMockDeliveries()[0]!;
    const xssDelivery = {
      ...baseDelivery,
      statusCode: 500,
      responseHeaders: {
        'content-type': 'text/html',
        'x-xss-header': XSS_PAYLOAD,
      },
      responseBodyRaw: `<html><body>${XSS_PAYLOAD}</body></html>`,
    };

    const { container } = render(
      <DeliveryInspector delivery={xssDelivery} onClose={vi.fn()} />
    );

    // Switch to Response Wire tab
    fireEvent.click(screen.getByRole('tab', { name: /Response Wire/i }));

    const responsePre = screen.getByTestId('inspector-response-body');
    expect(responsePre).toHaveTextContent(XSS_PAYLOAD);
    expect(container.querySelectorAll('script')).toHaveLength(0);
    expect(container.querySelectorAll('img')).toHaveLength(0);
    expect(container.querySelectorAll('iframe')).toHaveLength(0);
  });
});
