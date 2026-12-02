import { formatBytes } from '@omnidesk/ui-shared';
import { useVirtualizer } from '@tanstack/react-virtual';
import { useEffect, useRef, useState } from 'react';

import { FileIcon, Icon } from '../../components/Icon';
import { Segmented, Switch } from '../../components/ui';
import { api, type DirectoryEntryInfo, type PacerModeWire, type PacerSnapshot } from '../../lib/api';
import { useApp } from '../../store/app';

type UiPacerChoice = 'auto' | 'cap20' | 'unlimited';

export function FileTransferView() {
  const notify = useApp((s) => s.notify);
  const localScrollRef = useRef<HTMLDivElement>(null);
  const [entries, setEntries] = useState<DirectoryEntryInfo[]>([]);
  const [choice, setChoice] = useState<UiPacerChoice>('auto');
  const [screenMotion, setScreenMotion] = useState(false);
  const [snapshot, setSnapshot] = useState<PacerSnapshot | null>(null);

  useEffect(() => {
    void api.listDirectoryEntries().then(setEntries);
  }, []);

  useEffect(() => {
    const mode: PacerModeWire =
      choice === 'auto'
        ? { mode: 'auto_scavenger' }
        : choice === 'cap20'
          ? { mode: 'fixed_cap_kbps', kbps: 20_000 }
          : { mode: 'unlimited' };

    void api
      .evaluateScavengerPacer(mode, {
        estimatedLinkKbps: 60_000,
        videoTargetKbps: screenMotion ? 26_000 : 1_200,
        rtQueuingDelayMs: screenMotion ? 11.5 : 2.4,
        bulkQueuingDelayMs: screenMotion ? 12.0 : 3.0,
        screenInMotion: screenMotion,
      })
      .then(setSnapshot);
  }, [choice, screenMotion]);

  const rowVirtualizer = useVirtualizer({
    count: entries.length,
    getScrollElement: () => localScrollRef.current,
    estimateSize: () => 40,
    overscan: 8,
  });

  return (
    <div className="desk-home">
      <article className="desk-card">
        <div className="desk-card-head" style={{ justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Icon name="sliders" />
            <h2>Dual-Plane UDP & ScavengerPacer QoS</h2>
          </div>
          {snapshot && (
            <span className="desk-muted">
              Bulk Rate: <strong>{(snapshot.allowedBulkKbps / 1000).toFixed(1)} Mbps</strong> · Queue:{' '}
              {snapshot.observedQueueMs.toFixed(1)} ms ·{' '}
              {snapshot.yieldingToScreen ? 'Yielding to 60 FPS Screen' : 'Scavenging Spare Bandwidth'}
            </span>
          )}
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px', alignItems: 'center' }}>
          <Segmented<UiPacerChoice>
            label="Bulk Transfer Rate Limiter"
            value={choice}
            onChange={setChoice}
            options={[
              ['auto', 'Auto Scavenger (8 ms Queue Budget)'],
              ['cap20', 'Fixed 20 Mbps Cap'],
              ['unlimited', 'Unlimited'],
            ]}
          />
          <Switch
            checked={screenMotion}
            onChange={setScreenMotion}
            label="Simulate High-Motion Screen Stream Spike"
          />
        </div>
      </article>

      <section className="desk-hero-grid" style={{ marginTop: '14px' }}>
        <article className="desk-card">
          <div className="desk-card-head">
            <Icon name="folderOpen" />
            <h2>Local Workspace ({entries.length} items)</h2>
          </div>
          <div
            ref={localScrollRef}
            style={{ height: '300px', overflow: 'auto', position: 'relative' }}
          >
            <div style={{ height: `${rowVirtualizer.getTotalSize()}px`, position: 'relative' }}>
              {rowVirtualizer.getVirtualItems().map((vRow) => {
                const item = entries[vRow.index];
                return (
                  <div
                    key={item.path}
                    className="desk-node-row"
                    style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      width: '100%',
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start}px)`,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <FileIcon name={item.name} isDir={item.isDir} />
                      <span>{item.name}</span>
                    </div>
                    <div className="desk-inline-actions">
                      {!item.isDir && <span className="desk-muted">{formatBytes(item.sizeBytes)}</span>}
                      <button
                        type="button"
                        className="btn"
                        onClick={() =>
                          notify(
                            `Queued ${item.name} on Bulk-UDP-Plane (.omnipart + blake3 resumable)`,
                            'success',
                          )
                        }
                      >
                        <Icon name="upload" />
                        <span>Send</span>
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </article>

        <article className="desk-card">
          <div className="desk-card-head">
            <Icon name="globe" />
            <h2>Remote Peer Filesystem (Bulk-UDP-Plane)</h2>
          </div>
          <p className="desk-muted">
            Transfers run over an independent UDP path separated from real-time screen & input packets,
            resuming interrupted chunks via <code>.omnipart.digest</code> BLAKE3 manifests.
          </p>
          <div className="desk-node-list">
            {entries.slice(0, 6).map((item) => (
              <div key={`remote-${item.path}`} className="desk-node-row">
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <FileIcon name={item.name} isDir={item.isDir} />
                  <span>{item.name}</span>
                </div>
                <button
                  type="button"
                  className="btn"
                  onClick={() =>
                    notify(`Pulling ${item.name} via ScavengerPacer Bulk-UDP-Plane`, 'info')
                  }
                >
                  <Icon name="download" />
                  <span>Pull</span>
                </button>
              </div>
            ))}
          </div>
        </article>
      </section>
    </div>
  );
}
