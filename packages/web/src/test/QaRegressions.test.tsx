import { useState } from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  PROVIDER_SPECS,
  SCENARIO_SPECS,
  type CreateRunRequest,
  type PromoteCaptureResponse,
} from '@hookanvil/shared';
import { App } from '../App';
import {
  CampaignComposer,
  createInitialComposerState,
} from '../components/CampaignComposer';
import { TopBar } from '../components/TopBar';
import { inferSandboxTarget } from '../utils/format';
import { makeMockInboxSummary } from './fixtures';

describe('QA Regression Fixes (QA-01, QA-07a, QA-07b)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('QA-01: Sandbox target inference & Capture-to-Chaos Promote flow', () => {
    it('infers matching preset, stateProbeUrl, and sandboxResetUrl across all sandbox modes and custom URLs', () => {
      expect(inferSandboxTarget('/sandbox/hardened/stripe')).toEqual({
        preset: 'hardened',
        defaultStateProbeUrl: '/sandbox/hardened/state',
        defaultSandboxResetUrl: '/sandbox/hardened/reset',
      });

      expect(
        inferSandboxTarget('http://127.0.0.1:4040/sandbox/hardened/stripe')
      ).toEqual({
        preset: 'hardened',
        defaultStateProbeUrl: 'http://127.0.0.1:4040/sandbox/hardened/state',
        defaultSandboxResetUrl: 'http://127.0.0.1:4040/sandbox/hardened/reset',
      });

      expect(inferSandboxTarget('/sandbox/vulnerable/github')).toEqual({
        preset: 'vulnerable',
        defaultStateProbeUrl: '/sandbox/vulnerable/state',
        defaultSandboxResetUrl: '/sandbox/vulnerable/reset',
      });

      expect(
        inferSandboxTarget(
          'http://127.0.0.1:4040/sandbox/fault/toctou-race/stripe'
        )
      ).toEqual({
        preset: 'fault',
        faultBugId: 'toctou-race',
        defaultStateProbeUrl:
          'http://127.0.0.1:4040/sandbox/fault/toctou-race/state',
        defaultSandboxResetUrl:
          'http://127.0.0.1:4040/sandbox/fault/toctou-race/reset',
      });

      expect(
        inferSandboxTarget('http://127.0.0.1:3000/webhooks/stripe')
      ).toEqual({
        preset: 'custom',
        defaultStateProbeUrl: '',
        defaultSandboxResetUrl: '',
      });
    });

    it('wires promoted /sandbox/hardened/stripe capture to /sandbox/hardened/state (never vulnerable) when probe/reset are omitted', async () => {
      const summary = makeMockInboxSummary('cap_qa01', 'stripe-dev');
      const detail = {
        ...summary,
        query: {},
        headers: {
          'content-type': 'application/json',
          'stripe-signature': 't=1798479000,v1=demo',
        },
        rawBody: '{"id":"evt_qa01","type":"checkout.session.completed"}',
        parsedJson: { id: 'evt_qa01', type: 'checkout.session.completed' },
        sourceIp: '127.0.0.1',
      };

      // Server omits stateProbeUrl & sandboxResetUrl on hardened promote response
      const promotedPayload: PromoteCaptureResponse = {
        captureId: 'cap_qa01',
        suggestedConfig: {
          provider: 'stripe',
          scenarioId: 'custom-replay',
          targetUrl: 'http://127.0.0.1:4040/sandbox/hardened/stripe',
          customPayload: { id: 'evt_qa01', type: 'checkout.session.completed' },
          sourceCaptureId: 'cap_qa01',
          secretPlaceholder: '$HOOKANVIL_SECRET',
        },
      };

      let postedRunBody: CreateRunRequest | null = null;

      vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/health') {
          return new Response(
            JSON.stringify({
              status: 'ok',
              version: '1.0.0',
              uptimeMs: 1000,
              sqlite: { ok: true, mode: 'wal', path: ':memory:' },
              allowRemoteTargets: false,
              activeRuns: 0,
              sandboxDefaults: {
                primarySecret: 'whsec_hookanvil_sandbox_primary_v1',
                secondarySecret: 'whsec_hookanvil_sandbox_secondary_v1',
              },
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        if (url === '/api/providers') {
          return new Response(JSON.stringify({ providers: PROVIDER_SPECS }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (url === '/api/scenarios') {
          return new Response(JSON.stringify({ scenarios: SCENARIO_SPECS }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (url.startsWith('/api/runs') && (!init?.method || init.method === 'GET')) {
          return new Response(JSON.stringify({ runs: [], total: 0 }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (url === '/api/runs' && init?.method === 'POST') {
          postedRunBody = JSON.parse(String(init.body)) as CreateRunRequest;
          return new Response(
            JSON.stringify({
              runId: 'run_promoted_01',
              status: 'running',
              seed: 42,
              createdAt: '2026-12-28T17:50:00.000Z',
            }),
            { status: 202, headers: { 'content-type': 'application/json' } }
          );
        }
        if (url === '/api/inbox/cap_qa01/promote' && init?.method === 'POST') {
          return new Response(JSON.stringify(promotedPayload), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (url === '/api/inbox/cap_qa01') {
          return new Response(JSON.stringify({ capture: detail }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (url.startsWith('/api/inbox')) {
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
        }
        return new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      });

      render(<App />);

      // Navigate to Capture Inbox tab
      fireEvent.click(screen.getByRole('tab', { name: /Capture Inbox/i }));

      await waitFor(() => {
        expect(
          screen.getByRole('button', { name: /Promote to Chaos Campaign/i })
        ).toBeInTheDocument();
      });

      // Promote capture into Flight Recorder
      fireEvent.click(
        screen.getByRole('button', { name: /Promote to Chaos Campaign/i })
      );

      // Should switch back to Flight Recorder with promoted hardened target
      await waitFor(() => {
        expect(screen.getByLabelText(/Target Webhook URL/i)).toHaveValue(
          'http://127.0.0.1:4040/sandbox/hardened/stripe'
        );
      });

      // Submit campaign and verify stateProbeUrl & sandboxResetUrl match hardened (NOT vulnerable!)
      fireEvent.click(
        screen.getByRole('button', { name: /Run Chaos Campaign/i })
      );

      await waitFor(() => {
        expect(postedRunBody).not.toBeNull();
      });

      expect(postedRunBody!.targetUrl).toBe(
        'http://127.0.0.1:4040/sandbox/hardened/stripe'
      );
      expect(postedRunBody!.stateProbeUrl).toBe(
        'http://127.0.0.1:4040/sandbox/hardened/state'
      );
      expect(postedRunBody!.sandboxResetUrl).toBe(
        'http://127.0.0.1:4040/sandbox/hardened/reset'
      );
      expect(postedRunBody!.stateProbeUrl).not.toContain('vulnerable');
      expect(postedRunBody!.sandboxResetUrl).not.toContain('vulnerable');
    });
  });

  describe('QA-07a: CampaignComposer accepts relative /sandbox/* URLs', () => {
    it('submits cleanly with relative /sandbox/hardened/stripe and /sandbox/hardened/state inputs', () => {
      const onLaunch = vi.fn();

      function ComposerHarness() {
        const [form, setForm] = useState(() => createInitialComposerState());
        return (
          <CampaignComposer
            form={form}
            onChange={setForm}
            providers={[...PROVIDER_SPECS]}
            scenarios={[...SCENARIO_SPECS]}
            sandboxSecrets={{
              primary: 'whsec_hookanvil_sandbox_primary_v1',
              secondary: 'whsec_hookanvil_sandbox_secondary_v1',
            }}
            isRunning={false}
            progress={null}
            submitError={null}
            onClearError={vi.fn()}
            onLaunch={onLaunch}
            collapsed={false}
            onToggleCollapsed={vi.fn()}
          />
        );
      }

      render(<ComposerHarness />);

      const targetInput = screen.getByLabelText(
        /Target Webhook URL/i
      ) as HTMLInputElement;
      expect(targetInput.type).toBe('text');
      expect(targetInput.getAttribute('inputmode')).toBe('url');
      expect(targetInput.getAttribute('autocomplete')).toBe('off');

      fireEvent.change(targetInput, {
        target: { value: '/sandbox/hardened/stripe' },
      });

      // Open advanced section and enter relative state probe URL
      fireEvent.click(screen.getByRole('button', { name: /Probe & Budget/i }));
      const stateProbeInput = screen.getByLabelText(
        /State Probe URL/i
      ) as HTMLInputElement;
      expect(stateProbeInput.type).toBe('text');
      expect(stateProbeInput.getAttribute('inputmode')).toBe('url');
      expect(stateProbeInput.getAttribute('autocomplete')).toBe('off');

      fireEvent.change(stateProbeInput, {
        target: { value: '/sandbox/hardened/state' },
      });

      const formEl = targetInput.closest('form')!;
      expect(formEl.checkValidity()).toBe(true);

      fireEvent.submit(formEl);

      expect(onLaunch).toHaveBeenCalledTimes(1);
      expect(onLaunch).toHaveBeenCalledWith(
        expect.objectContaining({
          targetUrl: '/sandbox/hardened/stripe',
          stateProbeUrl: '/sandbox/hardened/state',
        })
      );
    });
  });

  describe('QA-07b: TopBar ARIA tablist semantics', () => {
    it('renders a role="tablist" with accessible label enclosing all workbench tabs', () => {
      render(
        <TopBar
          activeView="recorder"
          onSelectView={vi.fn()}
          health={null}
          healthError={false}
          ledgerOpen={true}
          onToggleLedger={vi.fn()}
          inboxCount={3}
          runCount={2}
        />
      );

      const tablist = screen.getByRole('tablist', { name: 'Workbench views' });
      expect(tablist).toBeInTheDocument();

      const tabs = within(tablist).getAllByRole('tab');
      expect(tabs).toHaveLength(3);
      expect(tabs[0]).toHaveAttribute('aria-selected', 'true');
      expect(tabs[1]).toHaveAttribute('aria-selected', 'false');
      expect(tabs[2]).toHaveAttribute('aria-selected', 'false');
    });
  });
});
