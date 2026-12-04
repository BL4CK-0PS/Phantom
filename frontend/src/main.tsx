import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import App from './App.tsx';

async function prepareApp(): Promise<void> {
  const params = new URLSearchParams(window.location.search);
  const useMocks = import.meta.env.VITE_USE_MOCKS === 'true' || params.get('mocks') === '1';
  if (useMocks) {
    const { worker } = await import('./api/mocks/browser');
    await worker.start({ onUnhandledRequest: 'bypass' });
  }
}

void prepareApp().then(() => {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
});
