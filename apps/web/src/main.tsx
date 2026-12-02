import { builtinTheme, resolveTheme, writeTheme } from 'omni-ui';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import 'omni-ui/styles.css';
import './styles.css';

import { App } from './App';

const theme = builtinTheme('midnight') ?? builtinTheme('aurora');
if (theme) {
  writeTheme(resolveTheme(theme, { accent: 'theme', systemAccent: null, material: false }), {
    platform: 'linux',
    density: 'comfortable',
    iconStyle: 'duotone',
    material: false,
    fontSize: 14,
  });
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
