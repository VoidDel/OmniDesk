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
  keyboard: [
    'rect:2.5,6,19,12,2',
    'M6.5 10h.01M10 10h.01M13.5 10h.01M17 10h.01',
    'M8 14.5h8',
  ],
  volume: ['M11 5L6 9H3v6h3l5 4z', 'M15.5 8.5a5 5 0 0 1 0 7', 'M18.5 5.5a9 9 0 0 1 0 13'],
  volumeOff: ['M11 5L6 9H3v6h3l5 4z', 'M16 9l5 6', 'M21 9l-5 6'],
  camera: [
    'M4.5 7.5h3l1.6-2.5h5.8l1.6 2.5h3A1.5 1.5 0 0 1 21 9v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18V9a1.5 1.5 0 0 1 1.5-1.5z',
    'circle:12,13,3.5',
  ],
  record: ['circle:12,12,9', 'circle:12,12,4'],
  pin: ['M9 3h6', 'M10 3v6l-3 4h10l-3-4V3', 'M12 13v8'],
  maximize: ['M4 9V5a1 1 0 0 1 1-1h4', 'M15 4h4a1 1 0 0 1 1 1v4', 'M20 15v4a1 1 0 0 1-1 1h-4', 'M9 20H5a1 1 0 0 1-1-1v-4'],
  minimize: ['M9 4v4a1 1 0 0 1-1 1H4', 'M20 9h-4a1 1 0 0 1-1-1V4', 'M15 20v-4a1 1 0 0 1 1-1h4', 'M4 15h4a1 1 0 0 1 1 1v4'],
} satisfies Record<string, string[]>;

registerIcons(EXTRA_ICONS);

export type IconName = BuiltinIconName | keyof typeof EXTRA_ICONS;

export { Icon, FileIcon, GitHubMark, badgeStyle };

export function Logo({ size = 22 }: { size?: number }) {
  return <img className="logo" src={appIcon} width={size} height={size} alt="" draggable={false} />;
}
