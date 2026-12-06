import { formatDeviceId, type ThemeMode } from '@omnidesk/ui-shared';
import { isTauri } from '@tauri-apps/api/core';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { builtinThemes, summarize, type Platform, type ThemeSummary } from 'omni-ui';
import { useEffect, useState, type MouseEvent as ReactMouseEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon, Logo, type IconName } from '../../components/Icon';
import { ContextMenu, type MenuItem } from '../../components/ui';
import { LANGUAGE_NAMES, SUPPORTED, systemLang } from '../../i18n';
import { isDark } from '../../lib/theme';
import { useApp, type NavSection, type SettingsTab } from '../../store/app';

const NAV_ITEMS: readonly { id: Exclude<NavSection, 'settings'>; icon: IconName }[] = [
  { id: 'remote', icon: 'monitor' },
  { id: 'devices', icon: 'grid' },
  { id: 'discovery', icon: 'radar' },
  { id: 'monitor', icon: 'shield' },
];

const SETTINGS_TABS: readonly { id: SettingsTab; icon: IconName }[] = [
  { id: 'general', icon: 'layout' },
  { id: 'appearance', icon: 'palette' },
  { id: 'network', icon: 'shareNodes' },
  { id: 'security', icon: 'shield' },
  { id: 'about', icon: 'info' },
];

const EDGES = [
  ['n', 'North'],
  ['s', 'South'],
  ['e', 'East'],
  ['w', 'West'],
  ['ne', 'NorthEast'],
  ['nw', 'NorthWest'],
  ['se', 'SouthEast'],
  ['sw', 'SouthWest'],
] as const;

const THEMES: ThemeSummary[] = builtinThemes.map((th) => summarize(th, true));

function useMaximized(enabled: boolean): boolean {
  const [max, setMax] = useState(false);
  useEffect(() => {
    if (!enabled || !isTauri()) return;
    const w = getCurrentWindow();
    void w.isMaximized().then(setMax);
    const un = w.onResized(() => void w.isMaximized().then(setMax));
    return () => {
      void un.then((f) => f());
    };
  }, [enabled]);
  return max;
}

function useMenu() {
  const [at, setAt] = useState<{ x: number; y: number; anchor: HTMLElement } | null>(null);
  const toggle = (e: ReactMouseEvent<HTMLElement>, alignEnd = false) => {
    const anchor = e.currentTarget;
    const r = anchor.getBoundingClientRect();
    setAt(at ? null : { x: alignEnd ? r.right - 220 : r.left, y: r.bottom + 4, anchor });
  };
  return { at, toggle, close: () => setAt(null) };
}

export function ResizeEdges({ platform }: { platform: Platform }) {
  const linux = platform === 'linux';
  const max = useMaximized(linux);
  if (!linux || max || !isTauri()) return null;
  return (
    <div className="resize-edges" aria-hidden="true">
      {EDGES.map(([cls, dir]) => (
        <div
          key={cls}
          className={cls}
          onPointerDown={(e) => {
            if (e.button !== 0) return;
            e.preventDefault();
            void getCurrentWindow().startResizeDragging(dir);
          }}
        />
      ))}
    </div>
  );
}

function WindowControls() {
  const { t } = useTranslation();
  const max = useMaximized(true);
  const run = (f: (w: ReturnType<typeof getCurrentWindow>) => Promise<void>) => () => {
    if (isTauri()) void f(getCurrentWindow());
  };
  return (
    <div className="winctl">
      <button type="button" aria-label={t('shell.window.minimize')} onClick={run((w) => w.minimize())}>
        <Icon name="minus" />
      </button>
      <button
        type="button"
        aria-label={max ? t('shell.window.restore') : t('shell.window.maximize')}
        onClick={run((w) => w.toggleMaximize())}
      >
        <Icon name={max ? 'restore' : 'square'} />
      </button>
      <button
        type="button"
        className="close"
        aria-label={t('shell.window.close')}
        onClick={run((w) => w.close())}
      >
        <Icon name="x" />
      </button>
    </div>
  );
}

function MenuButton({
  icon,
  label,
  items,
}: {
  icon: IconName;
  label: string;
  items: () => MenuItem[];
}) {
  const menu = useMenu();
  return (
    <>
      <button
        type="button"
        className="iconbtn"
        title={label}
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={menu.at !== null}
        onClick={(e) => menu.toggle(e, true)}
      >
        <Icon name={icon} />
      </button>
      {menu.at && (
        <ContextMenu
          x={menu.at.x}
          y={menu.at.y}
          items={items()}
          anchor={menu.at.anchor}
          onClose={menu.close}
        />
      )}
    </>
  );
}

export function TitleBar({ platform }: { platform: Platform }) {
  const {
    t,
    i18n: { language },
  } = useTranslation();
  const section = useApp((s) => s.section);
  const activeSession = useApp((s) => s.activeSession);
  const quickTarget = useApp((s) => s.quickTarget);
  const setQuickTarget = useApp((s) => s.setQuickTarget);
  const connectTo = useApp((s) => s.connectTo);
  const appearance = useApp((s) => s.settings.appearance);
  const lang = useApp((s) => s.settings.language || 'auto');
  const save = useApp((s) => s.saveSettings);
  const dark = isDark(appearance.mode);

  const themeItems = (): MenuItem[] => {
    const setMode = (m: ThemeMode) => () => void save((s) => (s.appearance.mode = m));
    const key = dark ? 'darkTheme' : 'lightTheme';
    return [
      {
        label: t('shell.theme.light'),
        icon: 'sun',
        checked: appearance.mode === 'light',
        run: setMode('light'),
      },
      {
        label: t('shell.theme.dark'),
        icon: 'moon',
        checked: appearance.mode === 'dark',
        run: setMode('dark'),
      },
      {
        label: t('shell.theme.system'),
        icon: 'monitor',
        checked: appearance.mode === 'system',
        run: setMode('system'),
      },
      { separator: true },
      ...THEMES.filter((th) => th.appearance === (dark ? 'dark' : 'light')).map(
        (th): MenuItem => ({
          label: th.name[language] ?? th.name['en-US'],
          checked: appearance[key] === th.id,
          run: () => void save((s) => (s.appearance[key] = th.id)),
        }),
      ),
    ];
  };

  const langItems = (): MenuItem[] => {
    const pick = (l: string) => () => void save((s) => (s.language = l));
    return [
      {
        label: t('shell.languageAuto', { name: LANGUAGE_NAMES[systemLang()] }),
        checked: lang === 'auto',
        run: pick('auto'),
      },
      { separator: true },
      ...SUPPORTED.map(
        (l): MenuItem => ({
          label: LANGUAGE_NAMES[l],
          checked: lang === l,
          run: pick(l),
        }),
      ),
    ];
  };

  return (
    <header className="titlebar" data-tauri-drag-region>
      <div className="tb-side" data-tauri-drag-region>
        <div className="ttl" data-tauri-drag-region>
          <b role="heading" aria-level={1}>
            {activeSession && section === 'remote'
              ? t('session.title')
              : section === 'discovery'
                ? t('shell.nav.discovery', { defaultValue: '发现' })
                : section === 'monitor'
                  ? t('shell.nav.monitor', { defaultValue: '被控监控' })
                  : t(`shell.nav.${section}`)}
          </b>
        </div>
      </div>
      <label className="searchbox">
        <Icon name="link" />
        <input
          id="quick-connect"
          type="search"
          value={quickTarget}
          placeholder={t('shell.search.placeholder')}
          aria-label={t('shell.search.label')}
          spellCheck={false}
          onChange={(e) => setQuickTarget(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && quickTarget.trim()) {
              void connectTo(quickTarget);
              setQuickTarget('');
            }
          }}
        />
      </label>
      <div className="tb-side end" data-tauri-drag-region>
        <MenuButton icon={dark ? 'moon' : 'sun'} label={t('shell.theme.title')} items={themeItems} />
        <MenuButton icon="globe" label={t('shell.language')} items={langItems} />
        {platform !== 'mac' && <WindowControls />}
      </div>
    </header>
  );
}

export function Sidebar({ platform }: { platform: Platform }) {
  const { t } = useTranslation();
  const version = useApp((s) => s.version);
  const section = useApp((s) => s.section);
  const settingsTab = useApp((s) => s.settingsTab);
  const setSection = useApp((s) => s.setSection);
  const setSettingsTab = useApp((s) => s.setSettingsTab);
  const inSettings = section === 'settings';

  const brand = (
    <>
      <Logo />
      <span className="brandname">
        OmniDesk<span className="ver">{version}</span>
      </span>
    </>
  );

  return (
    <aside className="sidebar">
      {platform === 'mac' ? (
        <>
          <div className="sb-top" data-tauri-drag-region />
          <div className="sb-brand">{brand}</div>
        </>
      ) : (
        <div className="sb-top" data-tauri-drag-region>
          {brand}
        </div>
      )}
      <nav className="sb-nav" aria-label={t('shell.mainNav')}>
        {NAV_ITEMS.map((it) => (
          <button
            key={it.id}
            type="button"
            className="nav-item"
            aria-current={section === it.id}
            onClick={() => setSection(it.id)}
          >
            <Icon name={it.icon} />
            <span className="lbl grow">
              {it.id === 'discovery'
                ? t('shell.nav.discovery', { defaultValue: '发现' })
                : it.id === 'monitor'
                  ? t('shell.nav.monitor', { defaultValue: '被控监控' })
                  : t(`shell.nav.${it.id}`)}
            </span>
          </button>
        ))}
      </nav>
      <div className="sb-bottom">
        <div
          id="sb-settings"
          className="sb-sub"
          data-open={inSettings}
          role="group"
          aria-label={t('shell.nav.settings')}
          inert={!inSettings}
        >
          <div>
            {SETTINGS_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                className="nav-item"
                aria-current={inSettings && settingsTab === tab.id}
                onClick={() => setSettingsTab(tab.id)}
              >
                <Icon name={tab.icon} />
                <span className="lbl">{t(`shell.settingsTabs.${tab.id}`)}</span>
              </button>
            ))}
          </div>
        </div>
        <button
          type="button"
          className="nav-item"
          aria-expanded={inSettings}
          aria-controls="sb-settings"
          onClick={() => setSection(inSettings ? 'remote' : 'settings')}
        >
          <Icon name="gear" />
          <span className="lbl grow">{t('shell.nav.settings')}</span>
          <Icon name="chevronUp" className="chev" />
        </button>
      </div>
    </aside>
  );
}

export function StatusBar() {
  const { t } = useTranslation();
  const nodes = useApp((s) => s.nodes);
  const onlineNodes = nodes.filter((n) => n.online !== false);
  const active = onlineNodes.find((n) => n.selected) ?? onlineNodes[0];
  const version = useApp((s) => s.version);
  const activeSession = useApp((s) => s.activeSession);

  return (
    <footer className="statusbar">
      <div className="lft">
        <span className="desk-dot ok" />
        <span>
          {activeSession
            ? t('status.inSession', { id: formatDeviceId(activeSession.targetId) })
            : t('app.ready')}
        </span>
      </div>
      <div className="mid">
        {active
          ? t('status.node', {
              region: active.region,
              rtt: active.rttMs,
              loss: (active.lossRatio * 100).toFixed(0),
            })
          : ''}
      </div>
      <div className="rgt">
        <span>
          <Icon name="lock" />
          {t('status.e2ee')}
        </span>
        <span>v{version}</span>
      </div>
    </footer>
  );
}
