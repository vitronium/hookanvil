import { render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { RunDiffView } from '../components/RunDiffView';
import { makeMockDiffResponse, makeMockRunSummaries } from './fixtures';

describe('RunDiffView', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('fetches and renders score delta, flipped invariants, duplicate effects delta, and latency delta', async () => {
    const [base, head] = makeMockRunSummaries();
    const diffPayload = makeMockDiffResponse();

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify(diffPayload), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    );

    render(
      <RunDiffView
        runs={[head, base]}
        baseRunId={base.id}
        headRunId={head.id}
        onChangeSelection={vi.fn()}
        onInspectRun={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('score-delta-value')).toHaveTextContent(
        '+62 pts'
      );
    });

    expect(screen.getByTestId('failed-invariants-delta')).toHaveTextContent(
      '-5'
    );
    expect(screen.getByTestId('duplicate-effects-delta')).toHaveTextContent(
      '-9'
    );
    expect(screen.getByTestId('p95-latency-delta')).toHaveTextContent(
      '-1815.2ms'
    );

    // Fixed & Regressed invariant spotlight cards
    expect(screen.getByTestId('fixed-invariants-card')).toHaveTextContent(
      'INV-CRYPTO-01'
    );
    expect(screen.getByTestId('fixed-invariants-card')).toHaveTextContent(
      'INV-CONC-02'
    );
    expect(screen.getByTestId('regressed-invariants-card')).toHaveTextContent(
      'INV-DRIFT-01'
    );
  });
});
