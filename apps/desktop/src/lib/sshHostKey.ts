/** An SSH server key the user has to accept before any credential is sent. */
export interface SshHostKeyPrompt {
  /** Such as `ssh-ed25519`; a server has one key of each type. */
  keyType: string;
  /** Fingerprint the server showed, as `ssh-keygen -l` prints it. */
  presented: string;
  /** The fingerprint trusted for this server so far, when it has changed. */
  expected?: string;
}

/** Reads the backend's `SSH_HOST_KEY_UNTRUSTED:<key type>|<presented>|<expected>` error. */
export function parseSshHostKeyError(err: unknown): SshHostKeyPrompt | undefined {
  const raw = err instanceof Error ? err.message : String(err);
  const m = /SSH_HOST_KEY_UNTRUSTED:([\w.@-]+)\|(SHA256:[\w+/=]+)\|(SHA256:[\w+/=]+)?$/.exec(raw);
  return m ? { keyType: m[1], presented: m[2], expected: m[3] } : undefined;
}

/** Prints the fingerprint of the same key on an OpenSSH server. */
export function fingerprintCommand(keyType: string): string {
  const name = /ed25519|ecdsa|rsa/.exec(keyType)?.[0];
  return `ssh-keygen -lf /etc/ssh/ssh_host_${name ?? '*'}_key.pub`;
}
