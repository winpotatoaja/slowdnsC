import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, X } from 'lucide-react';
import type {
  SlowDnsQtype,
  SshProxyType,
  SshTlsType,
  TunnelMode,
  TunnelProfile,
} from '../types';
import { bytesPerSecToMbps, typeShortLabel } from '../utils/format';

interface ProfileModalProps {
  profile: TunnelProfile | null;
  isOpen: boolean;
  darkMode?: boolean;
  onClose: () => void;
  onSave: (data: Partial<TunnelProfile>, id?: string) => Promise<void>;
}

const DEFAULT_PAYLOAD =
  'GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]';

export const ProfileModal: React.FC<ProfileModalProps> = ({
  profile,
  isOpen,
  darkMode = true,
  onClose,
  onSave,
}) => {
  const [type, setType] = useState<TunnelMode>('ssh');
  const [alias, setAlias] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');

  // SSH
  const [host, setHost] = useState('');
  const [hostPort, setHostPort] = useState('443');
  const [proxyType, setProxyType] = useState<SshProxyType>('None');
  const [proxy, setProxy] = useState('');
  const [proxyPort, setProxyPort] = useState('80');
  const [tlsType, setTlsType] = useState<SshTlsType>('None');
  const [sni, setSni] = useState('');
  const [udpgwPort, setUdpgwPort] = useState('7300');
  const [payload, setPayload] = useState(DEFAULT_PAYLOAD);

  // SlowDNS
  const [dnsResolver, setDnsResolver] = useState('1.1.1.1');
  const [typeDns, setTypeDns] = useState<SlowDnsQtype>('AUTO');
  const [dnsttDomain, setDnsttDomain] = useState('');
  const [dnsttPubKey, setDnsttPubKey] = useState('');

  // UDP Custom
  const [server, setServer] = useState('');
  const [ports, setPorts] = useState('1-65535');
  const [ucSni, setUcSni] = useState('');
  const [sendMbps, setSendMbps] = useState('20');
  const [recvMbps, setRecvMbps] = useState('15');
  const [streamWin, setStreamWin] = useState('16');
  const [connWin, setConnWin] = useState('40');
  const [idleTimeout, setIdleTimeout] = useState('30');
  const [disablePmtud, setDisablePmtud] = useState(false);

  const [advOpen, setAdvOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!isOpen) return;
    setError('');
    setAdvOpen(false);
    if (profile) {
      setType(profile.type);
      setAlias(profile.alias || '');
      setUsername(profile.username || '');
      setPassword(profile.password || '');

      setHost(profile.host || '');
      setHostPort(profile.host_port || '443');
      setProxyType(profile.proxy_type === 'HTTP' ? 'HTTP' : 'None');
      setProxy(profile.proxy || '');
      setProxyPort(profile.proxy_port || '80');
      setTlsType(profile.tls_type === 'TLS' ? 'TLS' : 'None');
      setSni(profile.sni || '');
      setUdpgwPort(profile.udpgw_port || '7300');
      setPayload(profile.payload ?? DEFAULT_PAYLOAD);

      setDnsResolver(profile.dns_resolver || '1.1.1.1');
      setTypeDns(profile.type_dns || 'AUTO');
      setDnsttDomain(profile.dnstt_domain || '');
      setDnsttPubKey(profile.dnstt_server_public_key || '');

      setServer(profile.server || '');
      setPorts(profile.ports || '1-65535');
      setUcSni(profile.uc_sni || '');
      setSendMbps(bytesPerSecToMbps(profile.send_bps, 2500000));
      setRecvMbps(bytesPerSecToMbps(profile.recv_bps, 1875000));
      setStreamWin(profile.receive_window_mib || '16');
      setConnWin(profile.connection_receive_window_mib || '40');
      setIdleTimeout(profile.udp_idle_timeout_sec || '30');
      setDisablePmtud(Boolean(profile.disable_pmtud));
    } else {
      setType('ssh');
      setAlias('');
      setUsername('');
      setPassword('');
      setHost('');
      setHostPort('443');
      setProxyType('None');
      setProxy('');
      setProxyPort('80');
      setTlsType('None');
      setSni('');
      setUdpgwPort('7300');
      setPayload(DEFAULT_PAYLOAD);
      setDnsResolver('1.1.1.1');
      setTypeDns('AUTO');
      setDnsttDomain('');
      setDnsttPubKey('');
      setServer('');
      setPorts('1-65535');
      setUcSni('');
      setSendMbps('20');
      setRecvMbps('15');
      setStreamWin('16');
      setConnWin('40');
      setIdleTimeout('30');
      setDisablePmtud(false);
    }
  }, [isOpen, profile]);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!alias.trim()) {
      setError('Profile name is required.');
      return;
    }
    if (alias.includes(',')) {
      setError('Profile name cannot contain commas (,). Use - or _ instead.');
      return;
    }

    const body: Partial<TunnelProfile> = {
      type,
      alias: alias.trim(),
      username: username.trim(),
      password,
    };

    if (type === 'ssh') {
      body.host = host.trim();
      body.host_port = hostPort.trim() || '443';
      body.proxy_type = proxyType;
      body.proxy = proxy.trim();
      body.proxy_port = proxyPort.trim() || '80';
      body.tls_type = tlsType;
      body.sni = sni.trim();
      body.udpgw_port = udpgwPort.trim() || '7300';
      body.payload = payload;
    } else if (type === 'slowdns') {
      body.dns_resolver = dnsResolver.trim() || '1.1.1.1';
      body.type_dns = typeDns;
      body.dnstt_domain = dnsttDomain.trim();
      body.dnstt_server_public_key = dnsttPubKey.trim();
    } else {
      body.server = server.trim();
      body.ports = ports.trim() || '1-65535';
      body.uc_sni = ucSni.trim();
      const sendBps = Math.floor(((Number(sendMbps || '20') * 1_000_000) / 8) + 0.5);
      const recvBps = Math.floor(((Number(recvMbps || '15') * 1_000_000) / 8) + 0.5);
      if (!Number.isFinite(sendBps) || sendBps < 0) {
        setError('Upload Limit (Mbps) must be a valid non-negative number.');
        return;
      }
      if (!Number.isFinite(recvBps) || recvBps < 0) {
        setError('Download Limit (Mbps) must be a valid non-negative number.');
        return;
      }
      body.send_bps = String(sendBps);
      body.recv_bps = String(recvBps);
      body.receive_window_mib = streamWin.trim() || '16';
      body.connection_receive_window_mib = connWin.trim() || '40';
      body.udp_idle_timeout_sec = idleTimeout.trim() || '30';
      body.disable_pmtud = disablePmtud;
    }

    setSaving(true);
    try {
      await onSave(body, profile?.id);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save profile.');
      if (type === 'udpcustom') setAdvOpen(true);
    } finally {
      setSaving(false);
    }
  };

  const inputClass = darkMode
    ? 'w-full rounded-[5px] border border-[rgba(128,128,128,0.4)] bg-[#2b2b2b] px-3 py-1.5 text-sm text-[#e0e0e0] placeholder-[#8b949e] focus:border-[#1689d7] focus:outline-none focus:ring-2 focus:ring-[#1689d7]/20'
    : 'w-full rounded-[5px] border border-[#cccccc] bg-white px-3 py-1.5 text-sm text-[#333333] placeholder-[#8b949e] focus:border-[#1689d7] focus:outline-none focus:ring-2 focus:ring-[#1689d7]/20';
  const labelClass = 'text-sm font-semibold sm:text-right';
  const hintClass = 'mt-1 text-xs opacity-70';
  const inlinePortLabelClass = 'shrink-0 text-[13px] font-semibold';
  const dividerClass = 'border-[rgba(128,128,128,0.22)]';

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-4 sm:py-10">
      <div
        className={`w-full max-w-2xl rounded-[8px] border border-[rgba(128,128,128,0.25)] shadow-xl ${
          darkMode ? 'bg-[#222222] text-[#e0e0e0]' : 'bg-white text-[#333333]'
        }`}
      >
        {/* Banner matching original edit.lua */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-t-[8px] border-b border-l-4 border-b-[rgba(128,128,128,0.25)] border-l-[#1689d7] bg-[rgba(128,128,128,0.05)] px-5 py-4">
          <div>
            <h2 className="text-[18px] font-bold">Profile Configuration</h2>
            <p className="text-[13px] opacity-75">
              Select a tunnel type (SSH HTTP / TLS, SlowDNS, or UDP Custom) and configure server details.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="max-w-[220px] truncate rounded-full border border-[rgba(22,137,215,0.35)] bg-[rgba(22,137,215,0.14)] px-3 py-1 text-[12px] font-bold text-[#1689d7]">
              [{typeShortLabel(type)}] {alias.trim() || 'New Profile'}
            </span>
            <button
              type="button"
              onClick={onClose}
              className="rounded-[4px] p-1 opacity-70 transition hover:bg-[rgba(128,128,128,0.15)] hover:opacity-100"
              aria-label="Close"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 bg-[rgba(128,128,128,0.03)] p-5">
          {error && (
            <div className="rounded-[4px] border border-[#ff4c4c]/40 bg-[#ff4c4c]/10 px-3.5 py-2 text-sm text-[#ff4c4c]">
              {error}
            </div>
          )}

          {/* Tunnel Type */}
          <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
            <label className={labelClass}>Tunnel Type :</label>
            <select
              className={inputClass}
              value={type}
              onChange={(e) => setType(e.target.value as TunnelMode)}
            >
              <option value="ssh">SSH HTTP / TLS</option>
              <option value="slowdns">SlowDNS</option>
              <option value="udpcustom">UDP Custom</option>
            </select>
          </div>

          {/* Alias */}
          <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
            <label className={labelClass}>Profile Name :</label>
            <input
              type="text"
              className={inputClass}
              placeholder="My Server"
              value={alias}
              onChange={(e) => setAlias(e.target.value.replace(/,/g, ''))}
              required
            />
          </div>

          <hr className={dividerClass} />

          {/* SSH Server Fields */}
          {type === 'ssh' && (
            <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
              <label className={labelClass}>SSH Host / IP :</label>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  className={inputClass}
                  placeholder="hostname, IPv4, or IPv6 address"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                />
                <span className={inlinePortLabelClass}>Port :</span>
                <input
                  type="text"
                  className={`${inputClass} w-20 shrink-0`}
                  placeholder="443"
                  value={hostPort}
                  onChange={(e) => setHostPort(e.target.value)}
                />
              </div>
            </div>
          )}

          {/* SlowDNS Fields */}
          {type === 'slowdns' && (
            <>
              <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={`${labelClass} sm:pt-1.5`}>DNS Resolver :</label>
                <div>
                  <input
                    type="text"
                    className={inputClass}
                    placeholder="1.1.1.1"
                    value={dnsResolver}
                    onChange={(e) => setDnsResolver(e.target.value)}
                  />
                  <p className={hintClass}>
                    SlowDNS currently uses an IPv4-only DNS transport.
                  </p>
                </div>
              </div>
              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={labelClass}>QTYPE :</label>
                <select
                  className={inputClass}
                  value={typeDns}
                  onChange={(e) => setTypeDns(e.target.value as SlowDnsQtype)}
                >
                  {(['AUTO', 'NS', 'TXT', 'MX', 'CNAME', 'NULL', 'SRV'] as SlowDnsQtype[]).map((q) => (
                    <option key={q} value={q}>
                      {q}
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={labelClass}>Name Server :</label>
                <input
                  type="text"
                  className={inputClass}
                  placeholder="ns-slowdns.example.com"
                  value={dnsttDomain}
                  onChange={(e) => setDnsttDomain(e.target.value)}
                />
              </div>
              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={labelClass}>Public Key :</label>
                <input
                  type="text"
                  className={inputClass}
                  placeholder="/root/server.pub or 64-char hex public key"
                  value={dnsttPubKey}
                  onChange={(e) => setDnsttPubKey(e.target.value)}
                />
              </div>
            </>
          )}

          {/* UDP Custom Server Fields */}
          {type === 'udpcustom' && (
            <>
              <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={`${labelClass} sm:pt-1.5`}>Server :</label>
                <div>
                  <input
                    type="text"
                    className={inputClass}
                    placeholder="sg.example.com or 104.2.3.4"
                    value={server}
                    onChange={(e) => setServer(e.target.value)}
                  />
                  <p className={hintClass}>
                    The UDP Custom QUIC endpoint requires IPv4 or a hostname with an A record.
                  </p>
                </div>
              </div>
              <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={`${labelClass} sm:pt-1.5`}>Port :</label>
                <div>
                  <input
                    type="text"
                    className={inputClass}
                    placeholder="1-65535"
                    value={ports}
                    onChange={(e) => setPorts(e.target.value)}
                  />
                  <p className={hintClass}>
                    Single port (e.g. 36712), comma-separated list, or port range such as 1-65535.
                  </p>
                </div>
              </div>
              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={labelClass}>SNI :</label>
                <input
                  type="text"
                  className={inputClass}
                  placeholder="Optional - leave blank to use Server"
                  value={ucSni}
                  onChange={(e) => setUcSni(e.target.value)}
                />
              </div>
            </>
          )}

          {/* Shared Credentials */}
          <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
            <label className={labelClass}>Username :</label>
            <input
              type="text"
              className={inputClass}
              placeholder={
                type === 'slowdns'
                  ? 'SSH Username'
                  : type === 'udpcustom'
                    ? 'UDP Custom username'
                    : 'passwall'
              }
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>
          <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
            <label className={labelClass}>Password :</label>
            <input
              type="text"
              className={inputClass}
              placeholder={
                type === 'slowdns'
                  ? 'SSH Password'
                  : type === 'udpcustom'
                    ? 'Enter password'
                    : 'your_password'
              }
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>

          {/* SSH Proxy, TLS & Payload */}
          {type === 'ssh' && (
            <>
              <hr className={dividerClass} />
              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={labelClass}>Proxy Type :</label>
                <select
                  className={inputClass}
                  value={proxyType}
                  onChange={(e) => setProxyType(e.target.value as SshProxyType)}
                >
                  <option value="None">None (Direct)</option>
                  <option value="HTTP">HTTP Proxy</option>
                </select>
              </div>
              {proxyType === 'HTTP' && (
                <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                  <label className={labelClass}>Remote Proxy :</label>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      className={inputClass}
                      placeholder="hostname, IPv4, or IPv6 address"
                      value={proxy}
                      onChange={(e) => setProxy(e.target.value)}
                    />
                    <span className={inlinePortLabelClass}>Port :</span>
                    <input
                      type="text"
                      className={`${inputClass} w-20 shrink-0`}
                      placeholder="80"
                      value={proxyPort}
                      onChange={(e) => setProxyPort(e.target.value)}
                    />
                  </div>
                </div>
              )}
              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={labelClass}>TLS Type :</label>
                <select
                  className={inputClass}
                  value={tlsType}
                  onChange={(e) => setTlsType(e.target.value as SshTlsType)}
                >
                  <option value="None">None (TCP)</option>
                  <option value="TLS">TLS (SSL/SNI)</option>
                </select>
              </div>
              {tlsType === 'TLS' && (
                <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                  <label className={labelClass}>SNI :</label>
                  <input
                    type="text"
                    className={inputClass}
                    placeholder="bug.example.com"
                    value={sni}
                    onChange={(e) => setSni(e.target.value)}
                  />
                </div>
              )}
              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={labelClass}>UDPGW Port :</label>
                <input
                  type="text"
                  className={inputClass}
                  placeholder="7300"
                  value={udpgwPort}
                  onChange={(e) => setUdpgwPort(e.target.value)}
                />
              </div>
              <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                <label className={`${labelClass} sm:pt-1.5`}>Payload :</label>
                <textarea
                  rows={4}
                  className={`${inputClass} font-mono text-xs`}
                  placeholder={DEFAULT_PAYLOAD}
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                />
              </div>
            </>
          )}

          {/* UDP Custom Collapsible Advanced Settings */}
          {type === 'udpcustom' && (
            <div className={`border-t pt-3 ${dividerClass}`}>
              <button
                type="button"
                onClick={() => setAdvOpen((v) => !v)}
                className="inline-flex items-center gap-2 rounded-[4px] border border-[rgba(128,128,128,0.28)] bg-[rgba(128,128,128,0.08)] px-3 py-1.5 text-[13px] font-semibold transition hover:border-[rgba(22,137,215,0.45)] hover:bg-[rgba(22,137,215,0.12)]"
              >
                {advOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                Advanced Settings
              </button>

              {advOpen && (
                <div className="mt-4 space-y-3 rounded-[6px] border border-[rgba(128,128,128,0.22)] bg-[rgba(128,128,128,0.04)] p-4">
                  <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                    <label className={`${labelClass} sm:pt-1.5`}>Upload Limit (Mbps) :</label>
                    <div>
                      <input
                        type="text"
                        className={inputClass}
                        value={sendMbps}
                        onChange={(e) => setSendMbps(e.target.value)}
                      />
                      <p className={hintClass}>Default: 20 Mbps.</p>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                    <label className={`${labelClass} sm:pt-1.5`}>Download Limit (Mbps) :</label>
                    <div>
                      <input
                        type="text"
                        className={inputClass}
                        value={recvMbps}
                        onChange={(e) => setRecvMbps(e.target.value)}
                      />
                      <p className={hintClass}>Default: 15 Mbps.</p>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                    <label className={`${labelClass} sm:pt-1.5`}>Stream Receive Window (MiB) :</label>
                    <div>
                      <input
                        type="text"
                        className={inputClass}
                        value={streamWin}
                        onChange={(e) => setStreamWin(e.target.value)}
                      />
                      <p className={hintClass}>Allowed: 1-16 MiB. Default: 16 MiB.</p>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                    <label className={`${labelClass} sm:pt-1.5`}>Connection Receive Window (MiB) :</label>
                    <div>
                      <input
                        type="text"
                        className={inputClass}
                        value={connWin}
                        onChange={(e) => setConnWin(e.target.value)}
                      />
                      <p className={hintClass}>
                        Allowed: 1-64 MiB; must be at least Stream Receive Window. Default: 40 MiB.
                      </p>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                    <label className={`${labelClass} sm:pt-1.5`}>UDP Idle Timeout (sec) :</label>
                    <div>
                      <input
                        type="text"
                        className={inputClass}
                        value={idleTimeout}
                        onChange={(e) => setIdleTimeout(e.target.value)}
                      />
                      <p className={hintClass}>Allowed: 30-300 seconds. Default: 30.</p>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[190px_1fr] sm:gap-4">
                    <label className={labelClass}>Disable PMTUD :</label>
                    <label className="inline-flex cursor-pointer items-center gap-2 text-xs opacity-85">
                      <input
                        type="checkbox"
                        checked={disablePmtud}
                        onChange={(e) => setDisablePmtud(e.target.checked)}
                        className="h-4 w-4"
                      />
                      Disable Path MTU Discovery on the QUIC UDP socket
                    </label>
                  </div>
                </div>
              )}
            </div>
          )}

          <div className={`flex items-center justify-end gap-2 border-t pt-4 ${dividerClass}`}>
            <button
              type="button"
              onClick={onClose}
              className="rounded-[4px] border border-[rgba(128,128,128,0.3)] bg-[rgba(128,128,128,0.08)] px-4 py-1.5 text-sm font-semibold transition hover:bg-[rgba(128,128,128,0.16)]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-[4px] border border-[#1689d7] bg-[#1689d7] px-5 py-1.5 text-sm font-semibold text-white transition hover:bg-[#0875bd] disabled:opacity-50"
            >
              {saving ? 'Saving...' : 'Save Profile'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
