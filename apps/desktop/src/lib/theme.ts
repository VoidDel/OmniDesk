import type { Density, Settings, ThemeMode } from '@omnidesk/ui-shared';
import { isTauri } from '@tauri-apps/api/core';
import { getCurrentWindow } from '@tauri-apps/api/window';
import {
  DEFAULT_DARK_THEME,
  DEFAULT_LIGHT_THEME,
  builtinTheme,
  resolveTheme,
  systemPrefersDark,
  writeTheme,
  writeThemeAnimated,
  type ApplyOptions,
  type Platform,
} from 'omni-ui';

export const ROW_HEIGHT: Record<Density, number> = {
  compact: 28,
  comfortable: 32,
  spacious: 40,
};

let materialSupported = false;
let systemAccent: string | null = null;

export function setSystemLook(o: { materialSupported: boolean; systemAccent: string | null }): void {
  materialSupported = o.materialSupported;
  systemAccent = o.systemAccent;
}

export function isDark(mode: ThemeMode): boolean {
  return mode === 'dark' || (mode === 'system' && systemPrefersDark());
}

export function applyTheme(a: Settings['appearance'], platform: Platform, animate = false): void {
  const dark = isDark(a.mode);
  const theme =
    builtinTheme(dark ? a.darkTheme : a.lightTheme) ??
    builtinTheme(dark ? DEFAULT_DARK_THEME : DEFAULT_LIGHT_THEME);
  if (!theme) return;
  const material = a.material && materialSupported;
  const resolved = resolveTheme(theme, { accent: a.accent || 'theme', systemAccent, material });
  const opts: ApplyOptions = {
    platform,
    density: a.density,
    iconStyle: 'duotone',
    material,
    fontSize: 14,
  };
  if (animate) writeThemeAnimated(resolved, opts);
  else writeTheme(resolved, opts);

  if (isTauri()) {
    void getCurrentWindow()
      .setTheme(a.mode === 'system' ? null : a.mode)
      .catch(() => undefined);
  }
}
