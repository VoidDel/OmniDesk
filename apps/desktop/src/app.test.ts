import { formatDeviceId } from '@omnidesk/ui-shared';
import { describe, expect, it } from 'vitest';

import { useApp } from './store/app';

describe('desktop shell bootstrap & URI routing', () => {
  it('formats nine-digit IDs consistently', () => {
    expect(formatDeviceId('301992104')).toBe('301 992 104');
  });

  it('routes ssh:// targets to standalone terminal with sanitized ssh command and blocks metacharacters', async () => {
    await useApp.getState().connectTo('ssh://devops@192.168.1.10:2222');
    expect(useApp.getState().section).toBe('remote');
    expect(useApp.getState().consumePendingSshCommand()).toBe('ssh -p 2222 devops@192.168.1.10\r');

    await useApp.getState().connectTo('ssh://bad;rm -rf /@192.168.1.10');
    expect(useApp.getState().consumePendingSshCommand()).toBeNull();
  });

  it('rejects browser auth callbacks with an unrecognized state nonce', async () => {
    useApp.setState({ pendingBrowserAuthStates: ['valid_state_123456'], accountToken: null });
    await useApp.getState().completeBrowserAuth('od_hand_dummy', 'forged_state_999999');
    expect(useApp.getState().accountToken).toBeNull();
  });
});
