import type { IconName } from '../../components/Icon';
import type { VaultProtocol } from '../../lib/api';

export const PROTOCOL_ICON: Record<VaultProtocol, IconName> = {
  desk: 'monitor',
  rdp: 'layout',
  ssh: 'terminal',
};

export const DEFAULT_PORT: Record<VaultProtocol, number> = {
  desk: 36588,
  rdp: 3389,
  ssh: 22,
};
