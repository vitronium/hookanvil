import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { PromoteCaptureResponse } from '@hookanvil/shared';
import { CaptureInboxView } from '../components/CaptureInboxView';
import { makeMockInboxSummary } from './fixtures';

describe('CaptureInboxView Promote Flow', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('lists captures, allows sending a sample webhook, and promotes capture into chaos composer', async () => {
    const summary = makeMockInboxSummary('cap_promo_01', 'stripe-dev');
    const detail = {
      ...summary,
      query: {},
      headers: {
        'content-type': 'application/json',
        'stripe-signature': 't=1798479000,v1=demo',
      },
      rawBody: '{"id":"evt_promo_1","type":"checkout.session.completed"}',
      parsedJson: { id: 'evt_promo_1', type: 'checkout.session.completed' },
      sourceIp: '127.0.0.1',
    };

    const promotedResponse: PromoteCaptureResponse = {
      captureId: 'cap_promo_01',
      suggestedConfig: {
        provider: 'stripe',
        scenarioId: 'custom-replay',
        targetUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/stripe',
        stateProbeUrl: 'http://127.0.0.1:4040/sandbox/vulnerable/state',
        customPayload: { id: 'evt_promo_1', type: 'checkout.session.completed' },
        sourceCaptureId: 'cap_promo_01',
        secretPlaceholder: '$HOOKANVIL_SECRET',
      },
    };

    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/inbox/cap_promo_01/promote' && init?.method === 'POST') {
          return new Response(JSON.stringify(promotedResponse), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (url === '/api/inbox/cap_promo_01') {
          return new Response(JSON.stringify({ capture: detail }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (url === '/inbox/stripe-dev' && init?.method === 'POST') {
          return new Response(
            JSON.stringify({
              captured: true,
              captureId: 'cap_promo_01',
              channel: 'stripe-dev',
              receivedAt: summary.receivedAt,
              detectedProvider: 'stripe',
              byteLength: 56,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        return new Response(
          JSON.stringify({
            channels: [
              {
                channel: 'stripe-dev',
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

    const onPromoteToComposer = vi.fn();

    render(<CaptureInboxView onPromoteToComposer={onPromoteToComposer} />);

    // Wait for capture detail to load
    await waitFor(() => {
      expect(
        screen.getByRole('button', { name: /Promote to Chaos Campaign/i })
      ).toBeInTheDocument();
    });

    // Test "Send Sample Webhook" button
    fireEvent.click(
      screen.getByRole('button', { name: /Send Sample Webhook/i })
    );
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        '/inbox/stripe-dev',
        expect.objectContaining({ method: 'POST' })
      );
    });

    // Test 1-click Promote flow
    fireEvent.click(
      screen.getByRole('button', { name: /Promote to Chaos Campaign/i })
    );

    await waitFor(() => {
      expect(onPromoteToComposer).toHaveBeenCalledWith(promotedResponse);
    });
  });
});
