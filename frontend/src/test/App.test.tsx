import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { AppRoutes } from '../app/App';
import { AppThemeProvider } from '../theme/ThemeProvider';

function renderAt(initialPath: string) {
  return render(
    <AppThemeProvider>
      <MemoryRouter initialEntries={[initialPath]}>
        <AppRoutes />
      </MemoryRouter>
    </AppThemeProvider>,
  );
}

describe('CyberSentinelAI desktop shell and navigation', () => {
  it('renders CyberSentinelAI branding without Bureau Veritas branding', () => {
    renderAt('/');

    expect(screen.getByText('CyberSentinelAI')).toBeInTheDocument();
    expect(document.body.textContent ?? '').not.toMatch(/Bureau Veritas/i);
  });

  it('renders all 7 navigation items and Overview dashboard with mock notice', () => {
    renderAt('/');

    const expectedNavLabels = [
      'Overview',
      'Assessments',
      'Targets',
      'Findings',
      'Reports',
      'Activity Log',
      'Settings',
    ];
    for (const label of expectedNavLabels) {
      expect(screen.getAllByText(label).length).toBeGreaterThan(0);
    }

    expect(screen.getByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
    expect(screen.getByText(/Preview layout with static placeholder data/i)).toBeInTheDocument();
    expect(screen.getByText('Recent Activity')).toBeInTheDocument();

    const startButton = screen.getByRole('button', { name: /Start Assessment/i });
    fireEvent.click(startButton);
    expect(screen.getByText('Assessment Execution Not Enabled Yet')).toBeInTheDocument();
  });

  it('navigates to placeholder pages for unimplemented sections', () => {
    renderAt('/targets');

    expect(screen.getByRole('heading', { level: 1, name: 'Targets' })).toBeInTheDocument();
    expect(screen.getByText(/Targets is not implemented yet/i)).toBeInTheDocument();
  });
});
