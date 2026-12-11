import { useTranslation } from 'react-i18next';

import { fingerprintCommand, type SshHostKeyPrompt } from '../lib/sshHostKey';
import { Modal } from './ui';

/** Asks the user to compare an SSH server's key before the credentials are sent to it. */
export function SshHostKeyDialog({
  target,
  prompt,
  onTrust,
  onCancel,
}: {
  target: string;
  prompt: SshHostKeyPrompt;
  onTrust: () => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const mono = { margin: 0, wordBreak: 'break-all', userSelect: 'text' } as const;
  return (
    <Modal
      title={t('terminal.hostKey.title')}
      onClose={onCancel}
      closeLabel={t('common.close')}
      width={460}
      footer={
        <>
          {/* Not the other button: Enter, pressed twice in the password field, must not accept. */}
          <button type="button" className="btn" data-autofocus onClick={onCancel}>
            {t('common.cancel')}
          </button>
          <button type="button" className="btn primary" onClick={onTrust}>
            {t('rdp.cert.trust')}
          </button>
        </>
      }
    >
      <div className="form-stack">
        <p className={prompt.expected ? 'err' : undefined} role="alert" style={{ margin: 0 }}>
          {t(prompt.expected ? 'terminal.hostKey.changed' : 'terminal.hostKey.first', { target })}
        </p>
        <p className="mono" style={mono}>
          {prompt.keyType}
          <br />
          {prompt.presented}
        </p>
        {prompt.expected && (
          <p className="hint mono" style={mono}>
            {t('rdp.cert.expected')} {prompt.expected}
          </p>
        )}
        <p className="hint" style={mono}>
          {t('terminal.hostKey.check')}
          <br />
          <span className="mono">{fingerprintCommand(prompt.keyType)}</span>
        </p>
      </div>
    </Modal>
  );
}
