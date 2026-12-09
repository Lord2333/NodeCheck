import { render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import indexHtml from '../index.html?raw';
import { App } from '../src/App';
import { BrandLogo } from '../src/components/BrandLogo';
import { api } from '../src/lib/api';
import { LoginPage } from '../src/pages/Login';

describe('BrandLogo & Favicon Integration (C3)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders C3 SVG geometry with Deep Electric gradient and unique gradient IDs across instances', () => {
    const { container } = render(
      <div>
        <BrandLogo size={28} />
        <BrandLogo size={40} />
      </div>,
    );

    const svgs = Array.from(container.querySelectorAll('svg[data-brand-logo="nodecheck"]'));
    expect(svgs).toHaveLength(2);
    expect(svgs[0]).toHaveAttribute('width', '28');
    expect(svgs[0]).toHaveAttribute('height', '28');
    expect(svgs[1]).toHaveAttribute('width', '40');
    expect(svgs[1]).toHaveAttribute('height', '40');

    const gradients = Array.from(container.querySelectorAll('linearGradient'));
    expect(gradients).toHaveLength(2);
    const id0 = gradients[0]?.getAttribute('id');
    const id1 = gradients[1]?.getAttribute('id');
    expect(id0).toBeTruthy();
    expect(id1).toBeTruthy();
    expect(id0).not.toBe(id1);

    const stops = Array.from(gradients[0]?.querySelectorAll('stop') ?? []).map((s) =>
      s.getAttribute('stop-color'),
    );
    expect(stops).toEqual(['#3B82F6', '#1D4ED8', '#172554']);

    const paths = Array.from(svgs[0]?.querySelectorAll('path') ?? []);
    expect(paths).toHaveLength(5);
    const circles = Array.from(svgs[0]?.querySelectorAll('circle') ?? []);
    expect(circles).toHaveLength(4);
    expect(circles[3]).toHaveAttribute('fill', '#34D399');
  });

  it('renders BrandLogo in LoginPage instead of temporary Radio icon', () => {
    const { container } = render(<LoginPage onLoggedIn={() => {}} />);
    expect(container.querySelector('svg[data-brand-logo="nodecheck"]')).not.toBeNull();
    expect(container.querySelector('.lucide-radio')).toBeNull();
  });

  it('renders distinct BrandLogo instances in App sidebar and mobile header', async () => {
    vi.spyOn(api.auth, 'me').mockResolvedValue({
      actor: 'admin',
      method: 'session',
      email: null,
      mustChangePassword: false,
      cfAccessMode: 'off',
      sessionExpiresAt: null,
    });

    const { container } = render(<App />);

    await waitFor(() => {
      expect(screen.getAllByText('NodeCheck').length).toBeGreaterThanOrEqual(2);
    });

    const logos = Array.from(container.querySelectorAll('svg[data-brand-logo="nodecheck"]'));
    expect(logos.length).toBeGreaterThanOrEqual(2);
    expect(container.querySelector('.lucide-radio')).toBeNull();

    const gradIds = logos
      .map((svg) => svg.querySelector('linearGradient')?.getAttribute('id'))
      .filter(Boolean);
    expect(new Set(gradIds).size).toBe(gradIds.length);
  });

  it('declares favicon.ico, favicon.svg, apple-touch-icon.png, and theme-color in index.html', () => {
    expect(indexHtml).toContain('href="/favicon.ico"');
    expect(indexHtml).toContain('href="/favicon.svg"');
    expect(indexHtml).toContain('href="/apple-touch-icon.png"');
    expect(indexHtml).toContain('content="#1D4ED8"');
  });
});
