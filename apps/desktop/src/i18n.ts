import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';

import enUS from '@locales/en-US.json';
import jaJP from '@locales/ja-JP.json';
import zhCN from '@locales/zh-CN.json';
import zhTW from '@locales/zh-TW.json';

export const SUPPORTED = ['zh-CN', 'en-US', 'zh-TW', 'ja-JP'] as const;
export type SupportedLang = (typeof SUPPORTED)[number];

export const LANGUAGE_NAMES: Record<SupportedLang, string> = {
  'zh-CN': '简体中文',
  'en-US': 'English',
  'zh-TW': '繁體中文',
  'ja-JP': '日本語',
};

export function systemLang(): SupportedLang {
  if (typeof navigator === 'undefined') return 'zh-CN';
  const nav = navigator.language || 'zh-CN';
  if (nav.startsWith('zh-TW') || nav.startsWith('zh-HK')) return 'zh-TW';
  if (nav.startsWith('zh')) return 'zh-CN';
  if (nav.startsWith('ja')) return 'ja-JP';
  return 'en-US';
}

void i18n.use(initReactI18next).init({
  resources: {
    'en-US': { translation: enUS },
    'zh-CN': { translation: zhCN },
    'zh-TW': { translation: zhTW },
    'ja-JP': { translation: jaJP },
  },
  lng: systemLang(),
  fallbackLng: 'en-US',
  interpolation: { escapeValue: false },
});

export default i18n;
