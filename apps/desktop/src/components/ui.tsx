import {
  type CSSProperties,
  type KeyboardEvent,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';
import { createPortal } from 'react-dom';
import { Icon } from 'omni-ui';

export {
  ContextMenu,
  Modal,
  PasswordInput,
  ProgressBar,
  Segmented,
  Switch,
  Tabs,
  Toasts,
  type MenuItem,
} from 'omni-ui';

export interface SelectProps<T extends string> {
  value: T;
  options: [T, string][];
  onChange: (v: T) => void;
  id?: string;
  label?: string;
  style?: CSSProperties;
}

/**
 * Always-custom-drawn omni-ui Select across all platforms (Windows, macOS, Linux).
 * Uses omni-ui's `.sel`, `.sel-val`, and `.ctx.sel-pop` styling instead of native OS `<select>`.
 */
export function Select<T extends string>({
  value,
  options,
  onChange,
  id,
  label,
  style,
}: SelectProps<T>) {
  const btn = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);

  const close = (refocus: boolean) => {
    setOpen(false);
    if (refocus) btn.current?.focus();
  };

  return (
    <>
      <button
        ref={btn}
        type="button"
        id={id}
        className="sel"
        style={style}
        aria-label={label}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => {
          if (['ArrowDown', 'ArrowUp', 'Enter', ' '].includes(e.key)) {
            e.preventDefault();
            setOpen(true);
          }
        }}
      >
        <span className="sel-val">
          {options.map(([v, text]) => (
            <span key={v} className={v === value ? 'on' : undefined} aria-hidden={v !== value}>
              {text}
            </span>
          ))}
        </span>
      </button>
      {open && btn.current && (
        <SelectList
          anchor={btn.current}
          options={options}
          value={value}
          onPick={(v) => {
            close(true);
            if (v !== value) onChange(v);
          }}
          onClose={close}
        />
      )}
    </>
  );
}

function SelectList<T extends string>({
  anchor,
  options,
  value,
  onPick,
  onClose,
}: {
  anchor: HTMLElement;
  options: [T, string][];
  value: T;
  onPick: (v: T) => void;
  onClose: (refocus: boolean) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [active, setActive] = useState(Math.max(0, options.findIndex(([v]) => v === value)));
  const [pos, setPos] = useState<CSSProperties>({ visibility: 'hidden', minWidth: 0 });

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const a = anchor.getBoundingClientRect();
    const below = window.innerHeight - a.bottom - 8;
    const above = a.top - 8;
    const up = el.scrollHeight > below && above > below;
    const max = Math.max(80, up ? above : below) - 4;
    const height = Math.min(el.scrollHeight, max);
    const width = Math.max(el.offsetWidth, a.width);
    const left =
      a.left + width > window.innerWidth - 8
        ? Math.max(8, a.right - width)
        : Math.max(8, a.left);
    setPos({
      left,
      top: up ? a.top - 4 - height : a.bottom + 4,
      minWidth: a.width,
      maxHeight: max,
    });
    el.focus();
  }, [anchor]);

  useEffect(() => {
    const el = ref.current;
    const item = el?.children[active] as HTMLElement | undefined;
    if (!el || !item) return;
    if (item.offsetTop < el.scrollTop) el.scrollTop = item.offsetTop - 4;
    else if (item.offsetTop + item.offsetHeight > el.scrollTop + el.clientHeight) {
      el.scrollTop = item.offsetTop + item.offsetHeight - el.clientHeight + 4;
    }
  }, [active, pos]);

  useEffect(() => {
    const down = (e: MouseEvent) => {
      const target = e.target as Node;
      if (!ref.current?.contains(target) && !anchor.contains(target)) onClose(false);
    };
    const moved = (e: Event) => {
      if (!ref.current?.contains(e.target as Node)) onClose(false);
    };
    const blur = () => onClose(false);
    window.addEventListener('mousedown', down, true);
    window.addEventListener('scroll', moved, true);
    window.addEventListener('resize', blur);
    window.addEventListener('blur', blur);
    return () => {
      window.removeEventListener('mousedown', down, true);
      window.removeEventListener('scroll', moved, true);
      window.removeEventListener('resize', blur);
      window.removeEventListener('blur', blur);
    };
  }, [anchor, onClose]);

  const onKey = (e: KeyboardEvent) => {
    const last = options.length - 1;
    const to = (
      {
        ArrowDown: active + 1,
        ArrowUp: active - 1,
        Home: 0,
        End: last,
        PageDown: active + 8,
        PageUp: active - 8,
      } as Record<string, number>
    )[e.key];
    if (to !== undefined) {
      e.preventDefault();
      setActive(Math.max(0, Math.min(last, to)));
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      const picked = options[active];
      if (picked) onPick(picked[0]);
    } else if (e.key === 'Escape' || e.key === 'Tab') {
      e.preventDefault();
      e.stopPropagation();
      onClose(true);
    } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const k = e.key.toLowerCase();
      const next = [...options.keys()]
        .map((i) => (active + 1 + i) % options.length)
        .find((i) => options[i]?.[1].toLowerCase().startsWith(k));
      if (next !== undefined) setActive(next);
    }
  };

  return createPortal(
    <div ref={ref} className="ctx sel-pop" role="listbox" tabIndex={-1} style={pos} onKeyDown={onKey}>
      {options.map(([v, text], i) => (
        <button
          key={v}
          type="button"
          role="option"
          aria-selected={v === value}
          className={i === active ? 'active' : undefined}
          onMouseEnter={() => setActive(i)}
          onClick={() => onPick(v)}
        >
          <span>{text}</span>
          {v === value && <Icon name="check" className="check" />}
        </button>
      ))}
    </div>,
    document.body,
  );
}
