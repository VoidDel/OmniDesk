import appIcon from '@icons/app-icon.svg';
import {
  Icon,
  FileIcon,
  GitHubMark,
  badgeStyle,
  registerIcons,
  type BuiltinIconName,
} from 'omni-ui';

const EXTRA_ICONS = {
  radar: ['circle:12,12,8.5', 'circle:12,12,4.5', 'circle-fill:12,12,1.6', 'M12 12l6-6'],
  shareNodes: [
    'circle:6,12,2.5',
    'circle:18,6,2.5',
    'circle:18,18,2.5',
    'M8.3 10.9l7.4-3.8',
    'M8.3 13.1l7.4 3.8',
  ],
  eyeOff: [
    'M3 3l18 18',
    'M10.6 10.6a2 2 0 0 0 2.8 2.8',
    'M9.9 5.1A10.5 10.5 0 0 1 12 5c5 0 9.3 3.1 11 7-0.7 1.6-1.8 3-3.2 4.2',
    'M6.2 6.2C4.1 7.6 2.5 9.6 1 12c1.7 3.9 6 7 11 7 1.6 0 3.1-.3 4.5-.9',
  ],
  power: ['M12 2v10', 'M18.4 6.6a9 9 0 1 1-12.8 0'],
  chat: ['M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z'],
  pencil: ['M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z', 'M15 5l4 4'],
  share: ['M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8', 'M16 6l-4-4-4 4', 'M12 2v13'],
  clock: ['circle:12,12,9', 'M12 7v5l3 2'],
  user: ['circle:12,8,4', 'M4 20a8 8 0 0 1 16 0'],
  externalLink: ['M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6', 'M15 3h6v6', 'M10 14L21 3'],
} satisfies Record<string, string[]>;

registerIcons(EXTRA_ICONS);

export type IconName = BuiltinIconName | keyof typeof EXTRA_ICONS;

export { Icon, FileIcon, GitHubMark, badgeStyle };

export function Logo({ size = 22 }: { size?: number }) {
  return <img className="logo" src={appIcon} width={size} height={size} alt="" draggable={false} />;
}
