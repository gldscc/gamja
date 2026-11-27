import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { getLocale } from '@/lib/i18n';
import { App } from './App';
import './styles/globals.css';

if (typeof document !== 'undefined' && document.documentElement) {
  document.documentElement.lang = getLocale();
}

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
