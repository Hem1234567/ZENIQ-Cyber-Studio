import React from 'react';
import { describe, it, expect, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import App from '../src/App';
import { useApp } from '../src/stores/app';

beforeEach(() => {
  cleanup();
  localStorage.clear();
  useApp.setState({ tabs: [{ id: 'page-dashboard', kind: 'page', page: 'dashboard', title: 'Dashboard', inputText: '', params: {}, outputText: '' }], activeTabId: 'page-dashboard', history: [], favorites: [], disabledTools: [], recipes: [], solvedChallenges: [], paletteOpen: false, sidebarCollapsed: false });
  if (!window.matchMedia) {
    // jsdom does not implement matchMedia
    (window as any).matchMedia = () => ({ matches: false, addEventListener: () => {}, removeEventListener: () => {} });
  }
});

describe('app shell', () => {
  it('renders the dashboard with real registry stats', () => {
    render(<App />);
    expect(screen.getByText('ZENIQ Cyber Studio')).toBeTruthy();
    expect(screen.getByText('Tool modules')).toBeTruthy();
    const stats = screen.getAllByText('Tools');
    expect(stats.length).toBeGreaterThan(0);
  });

  it('opens a tool from the sidebar search and runs the example', async () => {
    render(<App />);
    const search = screen.getByLabelText('Search tools');
    fireEvent.change(search, { target: { value: 'base64-encode' } });
    const btns = await screen.findAllByText('Base64 Encode');
    fireEvent.click(btns[0]);
    const exampleBtn = await screen.findByText('Example');
    fireEvent.click(exampleBtn);
    const runBtn = screen.getByRole('button', { name: /^Run/ });
    fireEvent.click(runBtn);
    await waitFor(() => expect(screen.getByLabelText('Tool output').textContent).toBe('SGVsbG8sIFpFTklRIQ=='));
  });

  it('opens the command palette with Ctrl+K and finds tools', async () => {
    render(<App />);
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    const input = await screen.findByLabelText('Search query');
    fireEvent.change(input, { target: { value: 'rot13' } });
    expect((await screen.findAllByText('ROT13')).length).toBeGreaterThan(0);
  });

  it('privacy mode stops history writes', () => {
    useApp.getState().setSettings({ privacyMode: true });
    useApp.getState().addHistory({ toolId: 'rot13', status: 'ok', inputPreview: 'x', outputPreview: 'y' });
    expect(useApp.getState().history.length).toBe(0);
    useApp.getState().setSettings({ privacyMode: false });
    useApp.getState().addHistory({ toolId: 'rot13', status: 'ok', inputPreview: 'x', outputPreview: 'y' });
    expect(useApp.getState().history.length).toBe(1);
  });

  it('favorites toggle works', () => {
    useApp.getState().toggleFavorite('rot13');
    expect(useApp.getState().favorites).toContain('rot13');
    useApp.getState().toggleFavorite('rot13');
    expect(useApp.getState().favorites).not.toContain('rot13');
  });
});
