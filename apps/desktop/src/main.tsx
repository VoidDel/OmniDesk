import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import 'omni-ui/styles.css';
import './styles/app.css';

import { App } from './App';
import i18n, { systemLang } from './i18n';
import { api } from './lib/api';
import { applyTheme, setSystemLook } from './lib/theme';
import { useApp } from './store/app';

async function init() {
  const boot = await api.bootstrap();
  setSystemLook({
    materialSupported: boot.materialSupported,
    systemAccent: boot.systemAccent,
  });
  const lang = boot.settings.language === 'auto' ? systemLang() : boot.settings.language;
  await i18n.changeLanguage(lang);
  applyTheme(boot.settings.appearance, boot.platform, false);

  useApp.setState({
    version: boot.version,
    platform: boot.platform,
    deviceId: boot.deviceId,
    oneTimeCode: boot.oneTimeCode,
    settings: boot.settings,
  });

  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App platform={boot.platform} />
    </StrictMode>,
  );
}

void init();
