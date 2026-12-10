import i18n from '../i18n';
import { useApp } from '../store/app';

/** Codes the desktop backend returns for changes to this computer's host. */
const HOST_ERRORS: Record<string, string> = {
  ELEVATION_CANCELLED: 'settings.service.errors.cancelled',
  ELEVATION_REQUIRED: 'settings.service.errors.cancelled',
  SERVICE_COMMAND_FAILED: 'settings.service.errors.failed',
  SERVICE_OTHER_OWNER: 'settings.service.errors.otherOwner',
  NOT_SIGNED_IN: 'settings.service.errors.notSignedIn',
};

/** Text to show for a failed change to this computer's host. */
export function hostErrorText(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const key = HOST_ERRORS[raw];
  return key ? i18n.t(key, { context: useApp.getState().platform }) : raw;
}
