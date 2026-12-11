// Entry point for the user console web application.
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { UserApp } from '@/apps/UserApp';
import { getLocale } from '@/lib/i18n';
import '../styles/globals.css';

if (typeof document !== 'undefined' && document.documentElement) {
  document.documentElement.lang = getLocale();
}

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <UserApp />
    </StrictMode>,
  );
}
