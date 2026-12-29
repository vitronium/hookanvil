import { useState } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WaterfallTimeline } from '../components/WaterfallTimeline';
import { DeliveryInspector } from '../components/DeliveryInspector';
import { makeMockDeliveries } from './fixtures';

function WaterfallWithInspectorHarness() {
  const deliveries = makeMockDeliveries();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selected = deliveries.find((d) => d.id === selectedId) ?? null;

  return (
    <div>
      <WaterfallTimeline
        deliveries={deliveries}
        ackTimeoutMs={1500}
        selectedPillar={null}
        selectedDeliveryId={selectedId}
        onSelectDelivery={setSelectedId}
        onClearPillarFilter={vi.fn()}
        isRunning={false}
      />
      {selected && (
        <DeliveryInspector
          delivery={selected}
          onClose={() => setSelectedId(null)}
        />
      )}
    </div>
  );
}

describe('WaterfallTimeline & DeliveryInspector', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders swimlanes, barrier burst skew callout, causal inversion badge, ACK budget, and opens inspector on click', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          runId: 'run_vuln_01',
          deliveryId: 'dlv_causal_ooo',
          command:
            "curl -i -X POST 'http://127.0.0.1:4040/sandbox/vulnerable/stripe' -H 'Stripe-Signature: t=1798479000,v1=1234567890ab'",
          notes: [
            'Raw signing secret is redacted ($HOOKANVIL_SECRET).',
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      )
    );

    render(<WaterfallWithInspectorHarness />);

    // Verify swimlanes
    expect(screen.getByTestId('swimlane-P1_CRYPTO')).toBeInTheDocument();
    expect(screen.getByTestId('swimlane-P2_CONCURRENCY')).toBeInTheDocument();
    expect(screen.getByTestId('swimlane-P3_CAUSAL_ORDER')).toBeInTheDocument();
    expect(screen.getByTestId('swimlane-P4_TIMEOUT_RETRY')).toBeInTheDocument();

    // Verify ACK budget indicator & line label
    expect(screen.getByTestId('ack-budget-indicator')).toHaveTextContent(
      'ACK Budget: 1500ms'
    );
    expect(screen.getByTestId('ack-budget-line-label')).toHaveTextContent(
      'ACK 1500ms'
    );

    // Verify barrier-synced burst cluster and launch skew callout
    expect(screen.getByTestId('barrier-burst-cluster')).toBeInTheDocument();
    expect(screen.getByTestId('barrier-skew-callout')).toHaveTextContent(
      'Δ launch: 240 µs'
    );

    // Verify causal inversion marker & retry chain marker
    expect(screen.getByTestId('causal-inversion-badge')).toHaveTextContent(
      'exp #1 → #3'
    );
    expect(screen.getByTestId('retry-chain-badge')).toHaveTextContent('retry #1');

    // Click causal out-of-order delivery to open Wire & HMAC Inspector
    fireEvent.click(screen.getByTestId('waterfall-delivery-dlv_causal_ooo'));

    expect(screen.getByTestId('delivery-inspector')).toBeInTheDocument();
    expect(screen.getByTestId('hmac-inspector-panel')).toBeInTheDocument();
    expect(screen.getByText('t=1798479000,v1=1234567890ab')).toBeInTheDocument();

    // Click Copy Safe curl button
    fireEvent.click(screen.getByRole('button', { name: /Copy Safe curl/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/runs/run_vuln_01/curl/dlv_causal_ooo?includeSecretPlaceholder=true',
        expect.any(Object)
      );
      expect(
        screen.getByText(/Shell-Escaped Reproducer/i)
      ).toBeInTheDocument();
    });
  });

  it('filters deliveries via inline Outcome Filter Bar (All, Alerts / Issues, 2xx, 401/403, 5xx / Slow)', () => {
    const base = makeMockDeliveries();
    const authGuardDelivery = {
      ...base[0]!,
      id: 'dlv_auth_401',
      sequenceIndex: 5,
      probeLabel: 'Tampered Signature Rejected',
      statusCode: 401,
      latencyUs: 3_100,
    };
    const serverCrashDelivery = {
      ...base[0]!,
      id: 'dlv_crash_500',
      pillarId: 'P5_SCHEMA_DRIFT' as const,
      sequenceIndex: 6,
      probeLabel: 'Strict Schema Crash',
      statusCode: 500,
      latencyUs: 12_000,
    };
    const deliveries = [...base, authGuardDelivery, serverCrashDelivery];

    render(
      <WaterfallTimeline
        deliveries={deliveries}
        ackTimeoutMs={1500}
        selectedPillar={null}
        selectedDeliveryId={null}
        onSelectDelivery={vi.fn()}
        onClearPillarFilter={vi.fn()}
        isRunning={false}
      />
    );

    // Default All shows all 7 frames
    expect(screen.getByTestId('waterfall-frame-count')).toHaveTextContent(
      '7 frames'
    );

    // Filter to 401/403 Auth Guard -> only dlv_auth_401
    fireEvent.click(screen.getByTestId('waterfall-outcome-filter-auth'));
    expect(screen.getByTestId('waterfall-frame-count')).toHaveTextContent(
      '1 frames'
    );
    expect(
      screen.getByTestId('waterfall-delivery-dlv_auth_401')
    ).toBeInTheDocument();
    expect(
      screen.queryByTestId('waterfall-delivery-dlv_burst_1')
    ).not.toBeInTheDocument();

    // Filter to 5xx / Slow -> dlv_retry_slow (1820ms > 1500ms budget) + dlv_crash_500 (HTTP 500)
    fireEvent.click(screen.getByTestId('waterfall-outcome-filter-5xx_slow'));
    expect(screen.getByTestId('waterfall-frame-count')).toHaveTextContent(
      '2 frames'
    );
    expect(
      screen.getByTestId('waterfall-delivery-dlv_retry_slow')
    ).toBeInTheDocument();
    expect(
      screen.getByTestId('waterfall-delivery-dlv_crash_500')
    ).toBeInTheDocument();
    expect(
      screen.queryByTestId('waterfall-delivery-dlv_auth_401')
    ).not.toBeInTheDocument();

    // Filter to Alerts / Issues -> causal inversion + slow retry + 500 crash (3 frames)
    fireEvent.click(screen.getByTestId('waterfall-outcome-filter-issues'));
    expect(screen.getByTestId('waterfall-frame-count')).toHaveTextContent(
      '3 frames'
    );
    expect(
      screen.getByTestId('waterfall-delivery-dlv_causal_ooo')
    ).toBeInTheDocument();
    expect(
      screen.getByTestId('waterfall-delivery-dlv_retry_slow')
    ).toBeInTheDocument();
    expect(
      screen.getByTestId('waterfall-delivery-dlv_crash_500')
    ).toBeInTheDocument();

    // Filter to 2xx -> 5 deliveries with HTTP 200
    fireEvent.click(screen.getByTestId('waterfall-outcome-filter-2xx'));
    expect(screen.getByTestId('waterfall-frame-count')).toHaveTextContent(
      '5 frames'
    );
    expect(
      screen.queryByTestId('waterfall-delivery-dlv_auth_401')
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId('waterfall-delivery-dlv_crash_500')
    ).not.toBeInTheDocument();

    // Reset to All -> back to 7 frames
    fireEvent.click(screen.getByTestId('waterfall-outcome-filter-all'));
    expect(screen.getByTestId('waterfall-frame-count')).toHaveTextContent(
      '7 frames'
    );
  });
});
