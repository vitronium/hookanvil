import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { PILLAR_SPECS } from '@hookanvil/shared';
import { ScorecardPanel } from '../components/ScorecardPanel';
import { makeMockRunDetail } from './fixtures';

describe('ScorecardPanel', () => {
  it('renders overall resilience score, all 6 pillar cards, and all 18 invariants', () => {
    const detail = makeMockRunDetail();
    const onSelectPillar = vi.fn();
    const onInspectDelivery = vi.fn();
    const onCompareRun = vi.fn();

    render(
      <ScorecardPanel
        detail={detail}
        selectedPillar={null}
        onSelectPillar={onSelectPillar}
        onInspectDelivery={onInspectDelivery}
        onCompareRun={onCompareRun}
      />
    );

    expect(screen.getByTestId('overall-score-value')).toHaveTextContent('38');
    expect(screen.getByText('Vulnerable Sandbox Baseline')).toBeInTheDocument();
    expect(screen.getByText(/seed 42/i)).toBeInTheDocument();
    expect(screen.getByText('JUnit XML')).toHaveAttribute(
      'href',
      '/api/runs/run_vuln_01/junit'
    );

    // Verify all 6 pillar cards render
    for (const pillar of PILLAR_SPECS) {
      expect(screen.getByTestId(`pillar-card-${pillar.id}`)).toBeInTheDocument();
    }

    // Verify invariants appear in matrix
    expect(screen.getByText('INV-CRYPTO-01')).toBeInTheDocument();
    expect(screen.getByText('INV-CONC-02')).toBeInTheDocument();
    expect(screen.getByText('INV-STATE-03')).toBeInTheDocument();
    expect(screen.getByText('18/18')).toBeInTheDocument();

    // Clicking a pillar card triggers filter callback
    fireEvent.click(screen.getByTestId('pillar-card-P1_CRYPTO'));
    expect(onSelectPillar).toHaveBeenCalledWith('P1_CRYPTO');

    // Clicking a related delivery pill triggers delivery inspection callback
    const deliveryJumpBtn = screen.getByTitle('Inspect delivery dlv_crypto_missing');
    fireEvent.click(deliveryJumpBtn);
    expect(onInspectDelivery).toHaveBeenCalledWith('dlv_crypto_missing');
  });

  it('filters invariants when a pillar is selected', () => {
    const detail = makeMockRunDetail();
    render(
      <ScorecardPanel
        detail={detail}
        selectedPillar="P2_CONCURRENCY"
        onSelectPillar={vi.fn()}
        onInspectDelivery={vi.fn()}
        onCompareRun={vi.fn()}
      />
    );

    expect(screen.getByText('INV-CONC-01')).toBeInTheDocument();
    expect(screen.getByText('INV-CONC-02')).toBeInTheDocument();
    expect(screen.queryByText('INV-CRYPTO-01')).not.toBeInTheDocument();
  });
});
