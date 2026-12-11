import i18n from '../i18n';

const REASONS = ['file_read', 'file_write', 'terminal', 'local_tunnel', 'lan_tunnel', 'lan_target'];

/**
 * Replaces the `HOST_DENIED:<feature>: <text>` a remote device refuses a feature with by a text that
 * says which setting on that device allows it. Anything else comes back unchanged.
 */
export function explainHostDenied(err: unknown): unknown {
  const raw = err instanceof Error ? err.message : err;
  if (typeof raw !== 'string') return err;
  const denied = /HOST_DENIED:(\w+): ?(.*)$/s.exec(raw);
  if (!denied) return err;
  const [, feature, text] = denied;
  return REASONS.includes(feature) ? i18n.t(`session.denied.${feature}`) : text;
}
