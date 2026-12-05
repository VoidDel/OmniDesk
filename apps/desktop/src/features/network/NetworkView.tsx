import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, ListRow, Panel, Pill, Stat } from '../../components/layout';
import { ProgressBar, Tabs } from '../../components/ui';
import { useApp } from '../../store/app';
import { AccountRelayPanel } from './AccountRelayPanel';

type NetTab = 'status' | 'relay';

export function NetworkView() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<NetTab>('status');
  const privateCount = useApp((s) => s.privateServers.length);

  return (
    <div className="pg">
      <Tabs<NetTab>
        id="net-tab"
        label={t('shell.nav.network')}
        value={tab}
        onChange={setTab}
        options={[
          ['status', t('network.tabs.status')],
          [
            'relay',
            privateCount ? `${t('network.tabs.relay')} (${privateCount})` : t('network.tabs.relay'),
          ],
        ]}
      />
      <div role="tabpanel" aria-labelledby={`net-tab-${tab}`} className="pg-stack">
        {tab === 'status' ? <NetworkStatus /> : <AccountRelayPanel />}
      </div>
    </div>
  );
}

function NetworkStatus() {
  const { t } = useTranslation();
  const nodes = useApp((s) => s.nodes);
  const natKind = useApp((s) => s.natKind);
  const observedAddr = useApp((s) => s.observedAddr);
  const directPort = useApp((s) => s.directPort);
  const network = useApp((s) => s.settings.network);
  const setSettingsTab = useApp((s) => s.setSettingsTab);
  const syncAccountNodes = useApp((s) => s.syncAccountNodes);

  const onlineNodes = nodes.filter((n) => n.online !== false);
  const active = onlineNodes.find((n) => n.selected) ?? onlineNodes[0];

  const natLabel =
    natKind === 'endpoint_independent'
      ? t('network.stat.natOpen')
      : natKind === 'offline'
        ? t('network.stat.natOffline')
        : t('network.stat.natLan');

  const natHint =
    natKind === 'endpoint_independent'
      ? (observedAddr ?? t('network.stat.natHint'))
      : t('network.stat.natLanHint', { port: directPort });

  return (
    <>
      <div className="stats">
        <Stat
          icon="gauge"
          label={t('network.stat.latency')}
          value={active ? `${active.rttMs} ms` : '—'}
          hint={
            active ? t('network.stat.jitter', { value: active.jitterMs.toFixed(1) }) : undefined
          }
        />
        <Stat icon="radar" label={t('network.stat.nat')} value={natLabel} hint={natHint} />
        <Stat
          icon="globe"
          label={t('network.stat.ipv6')}
          value={network.enableIpv6 ? t('common.on') : t('common.off')}
          hint={network.enableUpnp ? t('network.stat.upnpOn') : t('network.stat.upnpOff')}
        />
        <Stat
          icon="shareNodes"
          label={t('network.stat.assist')}
          value={network.peerRelayAssist ? t('common.on') : t('common.off')}
          hint={
            network.peerRelayAssist
              ? t('network.stat.assistOn', { mbps: network.maxPeerRelayMbps })
              : t('network.stat.assistOff')
          }
        />
      </div>

      <Panel
        icon="shareNodes"
        title={t('network.nodes.title')}
        desc={t('network.nodes.desc')}
        actions={
          <>
            <button type="button" className="btn" onClick={() => void syncAccountNodes()}>
              <Icon name="refresh" />
              <span>{t('network.account.sync')}</span>
            </button>
            <button type="button" className="btn" onClick={() => setSettingsTab('network')}>
              <Icon name="gear" />
              <span>{t('network.nodes.settings')}</span>
            </button>
          </>
        }
        list
      >
        {onlineNodes.length === 0 ? (
          <EmptyState
            icon="shareNodes"
            title={t('network.nodes.emptyTitle')}
            desc={t('network.nodes.emptyDesc')}
          />
        ) : (
          <div className="list">
            {onlineNodes.map((n) => {
              const load = n.activeUsers / Math.max(1, n.maxUsers);
              return (
                <ListRow
                  key={n.nodeId}
                  icon="drive"
                  tone={n.selected ? 'ok' : undefined}
                  title={n.region}
                  badge={
                    n.selected ? <Pill tone="ok">{t('network.nodes.current')}</Pill> : undefined
                  }
                  sub={
                    <span className="mono">
                      {n.nodeId} ·{' '}
                      {t('network.nodes.metrics', {
                        rtt: n.rttMs,
                        loss: (n.lossRatio * 100).toFixed(1),
                        mbps: n.availableMbps,
                      })}
                    </span>
                  }
                  meta={
                    <div className="load-row fixed">
                      <span>{t('network.nodes.load')}</span>
                      <ProgressBar value={load} />
                      <span className="num">{Math.round(load * 100)}%</span>
                    </div>
                  }
                />
              );
            })}
          </div>
        )}
      </Panel>
    </>
  );
}
