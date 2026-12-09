import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { ListRow, Panel, Pill, Stat } from '../../components/layout';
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

export function NetworkStatus() {
  const { t } = useTranslation();
  const nodes = useApp((s) => s.nodes);
  const accountToken = useApp((s) => s.accountToken);
  const privateServers = useApp((s) => s.privateServers);
  const natKind = useApp((s) => s.natKind);
  const observedAddr = useApp((s) => s.observedAddr);
  const directPort = useApp((s) => s.directPort);
  const network = useApp((s) => s.settings.network);
  const syncAccountNodes = useApp((s) => s.syncAccountNodes);

  const onlineNodes = nodes.filter((n) => n.online !== false);
  const active = onlineNodes.find((n) => n.selected) ?? onlineNodes[0];
  const showSelfHosted = Boolean(accountToken) && privateServers.length > 0;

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

      {showSelfHosted && (
        <Panel
          icon="shareNodes"
          title={t('network.servers.title')}
          desc={t('network.servers.desc')}
          actions={
            <button type="button" className="btn" onClick={() => void syncAccountNodes()}>
              <Icon name="refresh" />
              <span>{t('network.account.sync')}</span>
            </button>
          }
          list
        >
          <div className="list">
            {privateServers.map((srv) => {
              const maxBps = Math.max(1, srv.maxRelayMbps * 1_000_000);
              const load = Math.min(1, srv.usedBandwidthBps / maxBps);
              return (
                <ListRow
                  key={srv.serverId}
                  icon="drive"
                  tone={srv.online ? 'ok' : undefined}
                  title={srv.alias || srv.hostname || srv.serverId}
                  badge={
                    srv.online ? (
                      <Pill tone="ok">{t('common.online')}</Pill>
                    ) : (
                      <Pill tone="muted" dot={false}>
                        {t('common.offline')}
                      </Pill>
                    )
                  }
                  sub={
                    <span className="mono">
                      {srv.regionId} · {srv.publicAddr} ·{' '}
                      {srv.relayEnabled
                        ? t('network.servers.relayOn', { mbps: srv.maxRelayMbps })
                        : t('network.servers.relayOff')}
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
        </Panel>
      )}
    </>
  );
}
