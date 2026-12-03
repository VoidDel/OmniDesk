import type { ReactNode } from 'react';

import { Icon, type IconName } from './Icon';

export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'accent' | 'muted';

/** A titled surface: icon tile, heading, one-line description and optional header actions. */
export function Panel({
  icon,
  title,
  desc,
  actions,
  footer,
  children,
  className,
  list,
}: {
  icon?: IconName;
  title?: ReactNode;
  desc?: ReactNode;
  actions?: ReactNode;
  footer?: ReactNode;
  children?: ReactNode;
  className?: string;
  /** Tighter body padding for full-width list rows. */
  list?: boolean;
}) {
  return (
    <section className={`panel${className ? ` ${className}` : ''}`}>
      {(title || actions) && (
        <header className="panel-hd">
          {icon && (
            <span className="panel-ico" aria-hidden="true">
              <Icon name={icon} />
            </span>
          )}
          <div className="panel-ttl">
            {title && <h2>{title}</h2>}
            {desc && <p>{desc}</p>}
          </div>
          {actions && <div className="panel-act">{actions}</div>}
        </header>
      )}
      {children !== undefined && children !== null && children !== false && (
        <div className={`panel-bd${list ? ' list-bd' : ''}`}>{children}</div>
      )}
      {footer && <footer className="panel-ft">{footer}</footer>}
    </section>
  );
}

/** One row of a list: leading icon tile, title + subtitle, trailing meta and actions. */
export function ListRow({
  icon,
  tone,
  title,
  badge,
  sub,
  meta,
  actions,
}: {
  icon: IconName;
  tone?: Exclude<Tone, 'info' | 'muted'>;
  title: ReactNode;
  badge?: ReactNode;
  sub?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="lrow">
      <span className={`lrow-ico${tone ? ` ${tone}` : ''}`} aria-hidden="true">
        <Icon name={icon} />
      </span>
      <div className="lrow-main">
        <b>
          <span className="ellipsis">{title}</span>
          {badge}
        </b>
        {sub && <span>{sub}</span>}
      </div>
      {meta && <div className="lrow-meta">{meta}</div>}
      {actions && <div className="lrow-act">{actions}</div>}
    </div>
  );
}

export function Pill({ tone = 'muted', dot = true, children }: { tone?: Tone; dot?: boolean; children: ReactNode }) {
  return <span className={`pill ${tone}${dot ? '' : ' nodot'}`}>{children}</span>;
}

export function Stat({
  label,
  value,
  hint,
  icon,
  inset,
}: {
  label: ReactNode;
  value: ReactNode;
  hint?: ReactNode;
  icon?: IconName;
  inset?: boolean;
}) {
  return (
    <div className={`stat${inset ? ' inset' : ''}`}>
      <span className="k">
        {icon && <Icon name={icon} />}
        {label}
      </span>
      <span className="v">{value}</span>
      {hint && <span className="h">{hint}</span>}
    </div>
  );
}

export function Field({ label, hint, htmlFor, children }: { label: ReactNode; hint?: ReactNode; htmlFor?: string; children: ReactNode }) {
  return (
    <div className="field">
      <label htmlFor={htmlFor}>{label}</label>
      {children}
      {hint && <p className="hint">{hint}</p>}
    </div>
  );
}

export function SettingGroup({ title, children }: { title?: ReactNode; children: ReactNode }) {
  return (
    <>
      {title && <h3 className="set-title">{title}</h3>}
      <div className="set-group">{children}</div>
    </>
  );
}

export function SettingRow({ title, desc, col, children }: { title: ReactNode; desc?: ReactNode; col?: boolean; children?: ReactNode }) {
  return (
    <div className={`set-row${col ? ' col' : ''}`}>
      <div className="lab">
        <b>{title}</b>
        {desc && <small>{desc}</small>}
      </div>
      {children && <div className="ctl">{children}</div>}
    </div>
  );
}

export function EmptyState({ icon, title, desc, action }: { icon: IconName; title: ReactNode; desc?: ReactNode; action?: ReactNode }) {
  return (
    <div className="emptyst sm">
      <Icon name={icon} />
      <b>{title}</b>
      {desc && <p>{desc}</p>}
      {action}
    </div>
  );
}
