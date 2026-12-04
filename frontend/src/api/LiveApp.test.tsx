import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { HttpResponse, http, ws } from 'msw';
import { setupServer } from 'msw/node';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import App from '../App';
import { createHandlers, createMockState } from './mocks/handlers';
import { mockAnalystUser } from './mocks/data';

const notificationsWs = ws.link('/api/v1/ws');
const state = createMockState(null);
const server = setupServer(
  ...createHandlers(state),
  notificationsWs.addEventListener('connection', () => {}),
);

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => {
  server.resetHandlers();
  state.currentUser = null;
});
afterAll(() => server.close());

describe('Live API integration across all five screens', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    document.documentElement.dataset.theme = 'light';
    window.localStorage.clear();
  });

  it('requires authentication on 401, authenticates via CSRF POST /auth/login, and renders live API data across all 5 views', async () => {
    const user = userEvent.setup();
    render(<App initialMode="live" />);

    expect(await screen.findByTestId('login-screen')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: /Open offline synthetic preview/i }),
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText('Username'), 'amirtha');
    await user.type(screen.getByLabelText('Password'), 'hunter2-demo-pass');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByTestId('live-api-workspace')).toBeInTheDocument();
    expect(screen.getByText(/Signed in as/i)).toHaveTextContent('amirtha');
    expect(screen.queryByText(/Synthetic preview fixture/i)).not.toBeInTheDocument();

    // Investigation screen from /investigations/* + /sensors + /events/:id/pcap
    expect(
      await screen.findByRole('heading', { name: /blackspider session s-7f3a/i }),
    ).toBeInTheDocument();

    const nav = screen.getByRole('navigation', { name: 'Sections' });

    // Dashboard from /api/v1/dashboard/overview
    await user.click(within(nav).getByRole('link', { name: 'Dashboard' }));
    expect(await screen.findByTestId('dashboard-screen')).toBeInTheDocument();
    expect(screen.queryByText(/Synthetic preview fixture/i)).not.toBeInTheDocument();

    // Environment from /api/v1/environment
    await user.click(within(nav).getByRole('link', { name: 'Environment' }));
    expect(await screen.findByTestId('environment-screen')).toBeInTheDocument();

    // Controller from /api/v1/policies & /api/v1/actions & /api/v1/audit
    await user.click(within(nav).getByRole('link', { name: 'Controller' }));
    expect(await screen.findByTestId('controller-screen')).toBeInTheDocument();

    // Reports from GET /api/v1/reports
    await user.click(within(nav).getByRole('link', { name: 'Reports' }));
    const reportsScreen = await screen.findByTestId('reports-screen');
    expect(reportsScreen).toHaveTextContent('Grounded report from /api/v1/reports');
  });

  it('shows honest error state when /api/v1/me is unreachable and lets user choose preview explicitly', async () => {
    const user = userEvent.setup();
    state.currentUser = mockAnalystUser;
    server.use(
      http.get('/api/v1/me', () =>
        HttpResponse.json(
          { error: { code: 'internal', message: 'backend offline' } },
          { status: 500 },
        ),
      ),
    );

    render(<App initialMode="live" />);

    const errorEl = await screen.findByTestId('api-error');
    expect(within(errorEl).getByRole('alert')).toHaveTextContent('backend offline');
    expect(screen.queryByTestId('dashboard-screen')).not.toBeInTheDocument();

    await user.click(
      within(errorEl).getByRole('button', { name: /Open offline synthetic preview/i }),
    );
    expect(screen.getByText(/Synthetic preview fixtures/i)).toBeInTheDocument();
  });
});
