import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { CostCalculatorCard } from '../src/components/CostCalculatorCard';

describe('CostCalculatorCard', () => {
  it('recomputes Cloudflare Free Queues/D1 utilization live when polling interval or queue-saver toggle changes and applies zero-cost preset', () => {
    render(<CostCalculatorCard initialNodeCount={50} initialDedupRatio={0.9} />);

    const queuesEl = screen.getByTestId('queues-ops-value');
    const beforeSaverText = queuesEl.textContent ?? '';

    const saverToggle = screen.getByLabelText(/省队列模式/);
    fireEvent.click(saverToggle);

    const afterSaverText = screen.getByTestId('queues-ops-value').textContent ?? '';
    expect(screen.getByTestId('queues-ops-value')).toBeInTheDocument();
    expect(afterSaverText).not.toEqual(beforeSaverText);

    // Toggle queue saver back off and verify changing polling interval updates Queues ops live
    fireEvent.click(saverToggle);
    const pollInput = screen.getByLabelText(/轮询间隔/);
    const atDefaultPoll = screen.getByTestId('queues-ops-value').textContent ?? '';
    fireEvent.change(pollInput, { target: { value: '5' } });
    const atFastPoll = screen.getByTestId('queues-ops-value').textContent ?? '';
    expect(atFastPoll).not.toEqual(atDefaultPoll);

    // Apply 1-click zero-cost preset and verify green safety badge
    fireEvent.click(screen.getByRole('button', { name: /零成本推荐参数/ }));
    expect(screen.getByTestId('cf-overall-badge')).toHaveTextContent(/安全|绿/);
  });

  it('recomputes BT Probe monthly cost live when unit price and free quota change', () => {
    render(<CostCalculatorCard initialNodeCount={100} initialDedupRatio={1} />);

    // Enable BT Probe review count > 0, set unit price and free quota
    const btProbesInput = screen.getByLabelText(/宝塔单轮探针数/);
    fireEvent.change(btProbesInput, { target: { value: '3' } });

    const btUnitPriceInput = screen.getByLabelText(/宝塔单价/);
    fireEvent.change(btUnitPriceInput, { target: { value: '0.02' } });

    const btFreeQuotaInput = screen.getByLabelText(/宝塔月免费额度/);
    fireEvent.change(btFreeQuotaInput, { target: { value: '0' } });

    const costWithNoFree = screen.getByTestId('bt-monthly-cost').textContent ?? '';
    expect(costWithNoFree).not.toMatch(/0\.00/);

    // Increase free quota far above monthly credits -> cost drops to 0.00
    fireEvent.change(btFreeQuotaInput, { target: { value: '9999999' } });
    const costWithLargeFree = screen.getByTestId('bt-monthly-cost').textContent ?? '';
    expect(costWithLargeFree).toMatch(/0\.00/);
  });
});
