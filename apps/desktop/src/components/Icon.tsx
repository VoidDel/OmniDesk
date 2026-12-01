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
} satisfies Record<string, string[]>;

registerIcons(EXTRA_ICONS);

export type IconName = BuiltinIconName | keyof typeof EXTRA_ICONS;

export { Icon, FileIcon, GitHubMark, badgeStyle };

export function Logo({ size = 22 }: { size?: number }) {
  return <img className="logo" src={appIcon} width={size} height={size} alt="" draggable={false} />;
}
