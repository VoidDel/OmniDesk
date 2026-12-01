import { parseConnectTarget } from '@omnidesk/ui-shared';
import { describe, expect, it } from 'vitest';

describe('web client target parser', () => {
  it('parses desk IDs', () => {
    expect(parseConnectTarget('123 456 789')).toEqual({ protocol: 'desk', target: '123456789' });
  });
});
