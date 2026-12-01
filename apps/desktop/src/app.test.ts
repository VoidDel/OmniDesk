import { formatDeviceId } from '@omnidesk/ui-shared';
import { describe, expect, it } from 'vitest';

describe('desktop shell bootstrap helpers', () => {
  it('formats nine-digit IDs consistently', () => {
    expect(formatDeviceId('301992104')).toBe('301 992 104');
  });
});
