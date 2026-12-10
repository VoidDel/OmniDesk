import {
  type CSSProperties,
  type ReactNode,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';
import { createPortal } from 'react-dom';

import { Icon, type IconName } from '../../components/Icon';

/**
 * Building blocks of the remote-session toolbar: a trigger button that opens a popover menu,
 * and the rows that go inside it (sections, radio lists, switches, actions, key/value lines).
 * Only one menu is open at a time; the parent owns which one through `open` / `onOpenChange`.
 */

export function HudMenu({
  open,
  onOpenChange,
  icon,
  label,
  title,
  active = false,
  trigger,
  className,
  align = 'start',
  width,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  icon?: IconName;
  label?: ReactNode;
  title: string;
  active?: boolean;
  /** Replaces the default icon + label + chevron content of the trigger. */
  trigger?: ReactNode;
  className?: string;
  align?: 'start' | 'end';
  width?: number;
  children: ReactNode;
}) {
  const btn = useRef<HTMLButtonElement>(null);
  return (
    <>
      <button
        ref={btn}
        type="button"
        className={[
          'hud-btn',
          'has-menu',
          active ? 'active' : '',
          open ? 'open' : '',
          className ?? '',
        ]
          .filter(Boolean)
          .join(' ')}
        title={title}
        aria-label={title}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => onOpenChange(!open)}
      >
        {trigger ?? (
          <>
            {icon && <Icon name={icon} />}
            {label && <span className="hud-btn-lbl">{label}</span>}
            <Icon name="chevronDown" className="hud-chev" />
          </>
        )}
      </button>
      {open && btn.current && (
        <HudPopover
          anchor={btn.current}
          align={align}
          width={width}
          label={title}
          onClose={(refocus) => {
            onOpenChange(false);
            if (refocus) btn.current?.focus();
          }}
        >
          {children}
        </HudPopover>
      )}
    </>
  );
}

function HudPopover({
  anchor,
  align,
  width,
  label,
  onClose,
  children,
}: {
  anchor: HTMLElement;
  align: 'start' | 'end';
  width?: number;
  label: string;
  onClose: (refocus: boolean) => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<CSSProperties>({ visibility: 'hidden' });
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const place = () => {
      const a = anchor.getBoundingClientRect();
      const w = el.offsetWidth;
      const maxH = Math.max(120, window.innerHeight - a.bottom - 14);
      let left = align === 'end' ? a.right - w : a.left;
      left = Math.max(8, Math.min(left, window.innerWidth - w - 8));
      setPos({ left, top: a.bottom + 6, maxHeight: maxH, width });
    };
    place();
    el.focus({ preventScroll: true });
  }, [anchor, align, width]);

  useEffect(() => {
    const down = (e: MouseEvent) => {
      const target = e.target as Node;
      if (!ref.current?.contains(target) && !anchor.contains(target)) onCloseRef.current(false);
    };
    const blur = () => onCloseRef.current(false);
    window.addEventListener('mousedown', down, true);
    window.addEventListener('resize', blur);
    window.addEventListener('blur', blur);
    return () => {
      window.removeEventListener('mousedown', down, true);
      window.removeEventListener('resize', blur);
      window.removeEventListener('blur', blur);
    };
  }, [anchor]);

  return createPortal(
    <div
      ref={ref}
      className="hud-pop"
      role="menu"
      aria-label={label}
      tabIndex={-1}
      style={pos}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
          onCloseRef.current(true);
        }
      }}
    >
      {children}
    </div>,
    document.body,
  );
}

export function MenuSection({ title, children }: { title?: ReactNode; children: ReactNode }) {
  return (
    <div className="hud-sec">
      {title && <div className="hud-sec-t">{title}</div>}
      {children}
    </div>
  );
}

export function MenuRadio<T extends string>({
  value,
  options,
  onChange,
}: {
  value: T;
  options: [T, ReactNode][];
  onChange: (v: T) => void;
}) {
  return (
    <div role="group">
      {options.map(([v, text]) => (
        <button
          key={v}
          type="button"
          role="menuitemradio"
          aria-checked={v === value}
          className="hud-row"
          onClick={() => {
            if (v !== value) onChange(v);
          }}
        >
          <span className="hud-row-main">{text}</span>
          {v === value && <Icon name="check" className="hud-check" />}
        </button>
      ))}
    </div>
  );
}

export function MenuToggle({
  icon,
  label,
  desc,
  checked,
  onChange,
  tone,
}: {
  icon?: IconName;
  label: ReactNode;
  desc?: ReactNode;
  checked: boolean;
  onChange: (v: boolean) => void;
  tone?: 'danger';
}) {
  return (
    <button
      type="button"
      role="menuitemcheckbox"
      aria-checked={checked}
      className={`hud-row${tone ? ` ${tone}` : ''}`}
      onClick={() => onChange(!checked)}
    >
      {icon && <Icon name={icon} className="hud-row-ic" />}
      <span className="hud-row-main">
        <span>{label}</span>
        {desc && <small>{desc}</small>}
      </span>
      <span className={`hud-switch${checked ? ' on' : ''}`} aria-hidden="true" />
    </button>
  );
}

export function MenuAction({
  icon,
  label,
  desc,
  hint,
  onClick,
}: {
  icon?: IconName;
  label: ReactNode;
  desc?: ReactNode;
  hint?: ReactNode;
  onClick: () => void;
}) {
  return (
    <button type="button" role="menuitem" className="hud-row" onClick={onClick}>
      {icon && <Icon name={icon} className="hud-row-ic" />}
      <span className="hud-row-main">
        <span>{label}</span>
        {desc && <small>{desc}</small>}
      </span>
      {hint && <kbd className="hud-kbd">{hint}</kbd>}
    </button>
  );
}

export function MenuInfo({ rows }: { rows: [ReactNode, ReactNode][] }) {
  return (
    <dl className="hud-info">
      {rows.map(([k, v], i) => (
        <div key={i}>
          <dt>{k}</dt>
          <dd className="num">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Three-bar link quality glyph, coloured by tone. */
export function SignalBars({ tone }: { tone: 'ok' | 'warn' | 'danger' | 'muted' }) {
  const lit = tone === 'ok' ? 3 : tone === 'warn' ? 2 : tone === 'danger' ? 1 : 0;
  return (
    <span className={`hud-signal ${tone}`} aria-hidden="true">
      {[0, 1, 2].map((i) => (
        <i key={i} className={i < lit ? 'on' : undefined} />
      ))}
    </span>
  );
}

/** Plain icon button for the toolbar. */
export function HudIconButton({
  icon,
  title,
  onClick,
  pressed,
  tone,
}: {
  icon: IconName;
  title: string;
  onClick: () => void;
  pressed?: boolean;
  tone?: 'danger';
}) {
  return (
    <button
      type="button"
      className={`hud-btn icon${tone ? ` ${tone}` : ''}`}
      title={title}
      aria-label={title}
      aria-pressed={pressed}
      onClick={onClick}
    >
      <Icon name={icon} />
    </button>
  );
}
