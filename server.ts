import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { fileURLToPath } from 'node:url';
import type {
  CoreArtifact,
  DnsProto,
  MainConfig,
  ServiceStatus,
  SlowDnsQtype,
  SshProxyType,
  SshTlsType,
  TunnelMode,
  TunnelProfile,
} from './src/types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 3000;
const HOST = '0.0.0.0';

function readTextSafe(filePath: string, fallback = ''): string {
  try {
    return fs.readFileSync(filePath, 'utf-8');
  } catch {
    return fallback;
  }
}

function getVersion(): string {
  const raw = readTextSafe(path.join(__dirname, 'VERSION'), '7.3.0').trim();
  return raw || '7.3.0';
}

function normalizeMode(value: string | undefined): TunnelMode {
  if (value === 'slowdns' || value === 'udpcustom') return value;
  return 'ssh';
}

function normalizeDnsProto(value: string | undefined): DnsProto {
  const allowed: DnsProto[] = ['UDP', 'TCP', 'DoT', 'DoH', 'DoQ', 'DoH3'];
  return allowed.includes(value as DnsProto) ? (value as DnsProto) : 'UDP';
}

function normalizeQtype(value: string | undefined): SlowDnsQtype {
  const allowed: SlowDnsQtype[] = ['AUTO', 'NS', 'TXT', 'MX', 'CNAME', 'NULL', 'SRV'];
  return allowed.includes(value as SlowDnsQtype) ? (value as SlowDnsQtype) : 'AUTO';
}

function parseUciConfig(content: string): { main: MainConfig; profiles: TunnelProfile[] } {
  const main: MainConfig = {
    enabled: false,
    dns_proto: 'TCP',
    dns_ip: '8.8.8.8',
    dns_url: 'cloudflare-dns.com/dns-query',
    transport_mode: 'ssh',
    selected_profile: '',
    hostkey_pin: true,
    allow_insecure: false,
    udp_allow_insecure: false,
    debug_log: false,
  };

  const profiles: TunnelProfile[] = [];
  let currentSectionType = '';
  let currentSectionName = '';
  let currentProfile: Record<string, string> | null = null;

  const flushProfile = () => {
    if (currentSectionType === 'profile' && currentSectionName && currentProfile) {
      const ptype = normalizeMode(currentProfile.type);
      const profile: TunnelProfile = {
        id: currentSectionName,
        type: ptype,
        alias: currentProfile.alias || currentSectionName,
        username: currentProfile.username || '',
        password: currentProfile.password || '',
      };

      if (ptype === 'ssh') {
        profile.host = currentProfile.host || '';
        profile.host_port = currentProfile.host_port || '443';
        profile.proxy_type = (currentProfile.proxy_type === 'HTTP' ? 'HTTP' : 'None') as SshProxyType;
        profile.proxy = currentProfile.proxy || '';
        profile.proxy_port = currentProfile.proxy_port || '80';
        profile.tls_type = (currentProfile.tls_type === 'TLS' ? 'TLS' : 'None') as SshTlsType;
        profile.sni = currentProfile.sni || '';
        profile.udpgw_port = currentProfile.udpgw_port || '7300';
        profile.payload = currentProfile.payload || '';
      } else if (ptype === 'slowdns') {
        profile.dns_resolver = currentProfile.dns_resolver || '1.1.1.1';
        profile.type_dns = normalizeQtype(currentProfile.type_dns);
        profile.dnstt_domain = currentProfile.dnstt_domain || '';
        profile.dnstt_server_public_key = currentProfile.dnstt_server_public_key || '';
      } else {
        profile.server = currentProfile.server || '';
        profile.ports = currentProfile.ports || '1-65535';
        profile.uc_sni = currentProfile.uc_sni || '';
        profile.send_bps = currentProfile.send_bps || '2500000';
        profile.recv_bps = currentProfile.recv_bps || '1875000';
        profile.receive_window_mib = currentProfile.receive_window_mib || '16';
        profile.connection_receive_window_mib = currentProfile.connection_receive_window_mib || '40';
        profile.udp_idle_timeout_sec = currentProfile.udp_idle_timeout_sec || '30';
        profile.disable_pmtud = currentProfile.disable_pmtud === '1';
      }

      profiles.push(profile);
    }
    currentProfile = null;
  };

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const sectionMatch = line.match(/^config\s+(\S+)\s+'([^']+)'$/);
    if (sectionMatch) {
      flushProfile();
      currentSectionType = sectionMatch[1];
      currentSectionName = sectionMatch[2];
      if (currentSectionType === 'profile') {
        currentProfile = {};
      }
      continue;
    }

    const optMatch = line.match(/^option\s+(\S+)\s+'(.*)'$/);
    if (!optMatch) continue;
    const [, key, value] = optMatch;

    if (currentSectionType === 'sshtls' && currentSectionName === 'main') {
      if (key === 'enabled') main.enabled = value === '1';
      else if (key === 'dns_proto') main.dns_proto = normalizeDnsProto(value);
      else if (key === 'dns_ip') main.dns_ip = value;
      else if (key === 'dns_url') main.dns_url = value;
      else if (key === 'transport_mode') main.transport_mode = normalizeMode(value);
      else if (key === 'selected_profile') main.selected_profile = value;
      else if (key === 'hostkey_pin') main.hostkey_pin = value === '1';
      else if (key === 'allow_insecure') main.allow_insecure = value === '1';
      else if (key === 'udp_allow_insecure') main.udp_allow_insecure = value === '1';
      else if (key === 'debug_log') main.debug_log = value === '1';
    } else if (currentSectionType === 'profile' && currentProfile) {
      currentProfile[key] = value;
    }
  }
  flushProfile();

  return { main, profiles };
}

function serializeUciConfig(main: MainConfig, profiles: TunnelProfile[]): string {
  const esc = (v: string | undefined) => (v ?? '').replace(/'/g, "'\\''");
  const lines: string[] = [
    "config sshtls 'main'",
    `\toption enabled '${main.enabled ? '1' : '0'}'`,
    `\toption dns_proto '${esc(main.dns_proto)}'`,
    `\toption transport_mode '${esc(main.transport_mode)}'`,
    `\toption selected_profile '${esc(main.selected_profile)}'`,
    `\toption hostkey_pin '${main.hostkey_pin ? '1' : '0'}'`,
    `\toption allow_insecure '${main.allow_insecure ? '1' : '0'}'`,
    `\toption udp_allow_insecure '${main.udp_allow_insecure ? '1' : '0'}'`,
    `\toption debug_log '${main.debug_log ? '1' : '0'}'`,
  ];

  if (main.dns_proto === 'DoH' || main.dns_proto === 'DoH3') {
    lines.push(`\toption dns_url '${esc(main.dns_url)}'`);
  } else {
    lines.push(`\toption dns_ip '${esc(main.dns_ip)}'`);
  }

  for (const p of sortProfiles(profiles)) {
    lines.push('');
    lines.push(`config profile '${esc(p.id)}'`);
    lines.push(`\toption type '${p.type}'`);
    lines.push(`\toption alias '${esc(p.alias)}'`);

    if (p.type === 'ssh') {
      lines.push(`\toption host '${esc(p.host)}'`);
      lines.push(`\toption host_port '${esc(p.host_port || '443')}'`);
      lines.push(`\toption username '${esc(p.username)}'`);
      lines.push(`\toption password '${esc(p.password)}'`);
      lines.push(`\toption proxy_type '${esc(p.proxy_type || 'None')}'`);
      if (p.proxy_type === 'HTTP') {
        lines.push(`\toption proxy '${esc(p.proxy)}'`);
        lines.push(`\toption proxy_port '${esc(p.proxy_port || '80')}'`);
      }
      lines.push(`\toption tls_type '${esc(p.tls_type || 'None')}'`);
      if (p.tls_type === 'TLS') {
        lines.push(`\toption sni '${esc(p.sni)}'`);
      }
      lines.push(`\toption udpgw_port '${esc(p.udpgw_port || '7300')}'`);
      if (p.payload) lines.push(`\toption payload '${esc(p.payload)}'`);
    } else if (p.type === 'slowdns') {
      lines.push(`\toption dns_resolver '${esc(p.dns_resolver || '1.1.1.1')}'`);
      lines.push(`\toption type_dns '${esc(p.type_dns || 'AUTO')}'`);
      lines.push(`\toption dnstt_domain '${esc(p.dnstt_domain)}'`);
      lines.push(`\toption dnstt_server_public_key '${esc(p.dnstt_server_public_key)}'`);
      lines.push(`\toption username '${esc(p.username)}'`);
      lines.push(`\toption password '${esc(p.password)}'`);
    } else {
      lines.push(`\toption server '${esc(p.server)}'`);
      lines.push(`\toption ports '${esc(p.ports || '1-65535')}'`);
      if (p.uc_sni) lines.push(`\toption uc_sni '${esc(p.uc_sni)}'`);
      lines.push(`\toption username '${esc(p.username)}'`);
      lines.push(`\toption password '${esc(p.password)}'`);
      lines.push(`\toption send_bps '${esc(p.send_bps || '2500000')}'`);
      lines.push(`\toption recv_bps '${esc(p.recv_bps || '1875000')}'`);
      lines.push(`\toption receive_window_mib '${esc(p.receive_window_mib || '16')}'`);
      lines.push(`\toption connection_receive_window_mib '${esc(p.connection_receive_window_mib || '40')}'`);
      lines.push(`\toption udp_idle_timeout_sec '${esc(p.udp_idle_timeout_sec || '30')}'`);
      lines.push(`\toption disable_pmtud '${p.disable_pmtud ? '1' : '0'}'`);
    }
  }

  return lines.join('\n') + '\n';
}

function sortProfiles(list: TunnelProfile[]): TunnelProfile[] {
  const rank = (t: TunnelMode) => (t === 'ssh' ? 1 : t === 'slowdns' ? 2 : 3);
  return [...list].sort((a, b) => {
    const rDiff = rank(a.type) - rank(b.type);
    if (rDiff !== 0) return rDiff;
    const nDiff = a.alias.toLowerCase().localeCompare(b.alias.toLowerCase());
    if (nDiff !== 0) return nDiff;
    return a.id.localeCompare(b.id);
  });
}

function validatePortsSpec(raw: string): string | null {
  const value = raw.replace(/\s+/g, '');
  if (!value) return '1-65535';
  for (const part of value.split(',')) {
    const single = part.match(/^(\d+)$/);
    const range = part.match(/^(\d+)-(\d+)$/);
    if (single) {
      const n = Number(single[1]);
      if (!Number.isInteger(n) || n < 1 || n > 65535) return null;
    } else if (range) {
      const n1 = Number(range[1]);
      const n2 = Number(range[2]);
      if (!Number.isInteger(n1) || !Number.isInteger(n2) || n1 < 1 || n2 > 65535 || n1 > n2) return null;
    } else {
      return null;
    }
  }
  return value;
}

function parseMbpsToBytesPerSec(input: string | number | undefined, fallbackBytes: number): string {
  const cleaned = String(input ?? '').replace(',', '.').trim();
  if (!cleaned) return String(fallbackBytes);
  const mbps = Number(cleaned);
  if (!Number.isFinite(mbps) || mbps < 0) {
    throw new Error('Bandwidth limit (Mbps) must be a valid non-negative number.');
  }
  const bytes = Math.min(999999999999, Math.floor((mbps * 1_000_000) / 8 + 0.5));
  return String(bytes);
}

function sanitizeAndNormalizeProfile(input: Partial<TunnelProfile>, id: string): TunnelProfile {
  const type = normalizeMode(input.type);
  const alias = String(input.alias ?? '').trim();
  if (!alias) {
    throw new Error('Profile name is required.');
  }
  if (alias.includes(',')) {
    throw new Error('Profile name cannot contain commas (,). Use - or _ instead.');
  }

  const base: TunnelProfile = {
    id,
    type,
    alias,
    username: String(input.username ?? '').trim(),
    password: String(input.password ?? ''),
  };

  if (type === 'ssh') {
    const hostPort = String(input.host_port ?? '443').trim() || '443';
    const proxyPort = String(input.proxy_port ?? '80').trim() || '80';
    const udpgwPort = String(input.udpgw_port ?? '7300').trim() || '7300';
    for (const [label, val] of [
      ['SSH Port', hostPort],
      ['Proxy Port', proxyPort],
      ['UDPGW Port', udpgwPort],
    ] as const) {
      const n = Number(val);
      if (!/^\d+$/.test(val) || n < 1 || n > 65535) {
        throw new Error(`${label} must be a valid port (1-65535).`);
      }
    }
    return {
      ...base,
      host: String(input.host ?? '').trim(),
      host_port: hostPort,
      proxy_type: input.proxy_type === 'HTTP' ? 'HTTP' : 'None',
      proxy: String(input.proxy ?? '').trim(),
      proxy_port: proxyPort,
      tls_type: input.tls_type === 'TLS' ? 'TLS' : 'None',
      sni: String(input.sni ?? '').trim(),
      udpgw_port: udpgwPort,
      payload: String(input.payload ?? ''),
    };
  }

  if (type === 'slowdns') {
    return {
      ...base,
      dns_resolver: String(input.dns_resolver ?? '1.1.1.1').trim() || '1.1.1.1',
      type_dns: normalizeQtype(input.type_dns),
      dnstt_domain: String(input.dnstt_domain ?? '').trim(),
      dnstt_server_public_key: String(input.dnstt_server_public_key ?? '').trim(),
    };
  }

  const validPorts = validatePortsSpec(String(input.ports ?? '1-65535'));
  if (!validPorts) {
    throw new Error('Invalid UDP Custom port format. Use e.g. 36712 or 1-65535.');
  }

  const streamWinRaw = String(input.receive_window_mib ?? '16').trim() || '16';
  const connWinRaw = String(input.connection_receive_window_mib ?? '40').trim() || '40';
  const idleRaw = String(input.udp_idle_timeout_sec ?? '30').trim() || '30';

  const streamWin = Number(streamWinRaw);
  if (!/^\d+$/.test(streamWinRaw) || streamWin < 1 || streamWin > 16) {
    throw new Error('Stream Receive Window must be an integer between 1 and 16 MiB.');
  }
  const connWin = Number(connWinRaw);
  if (!/^\d+$/.test(connWinRaw) || connWin < 1 || connWin > 64) {
    throw new Error('Connection Receive Window must be an integer between 1 and 64 MiB.');
  }
  if (connWin < streamWin) {
    throw new Error(
      `Connection Receive Window (${connWin} MiB) must be at least Stream Receive Window (${streamWin} MiB).`
    );
  }
  const idleSec = Number(idleRaw);
  if (!/^\d+$/.test(idleRaw) || idleSec < 30 || idleSec > 300) {
    throw new Error('UDP Idle Timeout must be an integer between 30 and 300 seconds.');
  }

  // If send_bps/recv_bps look like plain bytes already (>= 1000), preserve; otherwise treat as Mbps input helper.
  const sendBytes = parseMbpsToBytesPerSec(
    input.send_bps !== undefined && Number(input.send_bps) > 1000
      ? String((Number(input.send_bps) * 8) / 1_000_000)
      : input.send_bps,
    2500000
  );
  const recvBytes = parseMbpsToBytesPerSec(
    input.recv_bps !== undefined && Number(input.recv_bps) > 1000
      ? String((Number(input.recv_bps) * 8) / 1_000_000)
      : input.recv_bps,
    1875000
  );

  return {
    ...base,
    server: String(input.server ?? '').trim(),
    ports: validPorts,
    uc_sni: String(input.uc_sni ?? '').trim(),
    send_bps: sendBytes,
    recv_bps: recvBytes,
    receive_window_mib: streamWinRaw,
    connection_receive_window_mib: connWinRaw,
    udp_idle_timeout_sec: idleRaw,
    disable_pmtud: Boolean(input.disable_pmtud),
  };
}

function loadCoreMatrix(): {
  version: string;
  openwrtVersions: string[];
  architectures: string[];
  artifacts: CoreArtifact[];
} {
  const version = getVersion();
  const sumsPath = path.join(__dirname, 'CORE', 'openwrt', 'SHA256SUMS');
  const content = readTextSafe(sumsPath, '');
  const artifacts: CoreArtifact[] = [];
  const versionSet = new Set<string>();
  const archSet = new Set<string>();

  for (const rawLine of content.split(/\r?\n/)) {
    const match = rawLine.trim().match(/^([a-f0-9]{64})\s+\.\/([^/]+)\/([^/]+)\/(.+)$/);
    if (!match) continue;
    const [, sha256, openwrtVersion, arch, relPath] = match;
    const fullPath = path.join(__dirname, 'CORE', 'openwrt', openwrtVersion, arch, relPath);
    let sizeBytes = 0;
    try {
      sizeBytes = fs.statSync(fullPath).size;
    } catch {
      sizeBytes = 0;
    }
    versionSet.add(openwrtVersion);
    archSet.add(arch);
    artifacts.push({ sha256, openwrtVersion, arch, path: relPath, sizeBytes });
  }

  return {
    version,
    openwrtVersions: Array.from(versionSet).sort(),
    architectures: Array.from(archSet).sort(),
    artifacts,
  };
}

function getLocalIpInfo(): string {
  const ifaces = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs) continue;
    for (const addr of addrs) {
      if (addr.family === 'IPv4' && !addr.internal) {
        return `${addr.address} (${name})`;
      }
    }
  }
  return '127.0.0.1 (lo)';
}

function timestamp(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `[${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}]`;
}

// Seed state from the imported OpenWrt UCI configuration file
const uciFilePath = path.join(__dirname, 'package', 'passwall-ssh', 'files', 'etc', 'config', 'passwall-ssh');
const initialParsed = parseUciConfig(readTextSafe(uciFilePath));
const coreMatrixCache = loadCoreMatrix();

const state: {
  main: MainConfig;
  profiles: TunnelProfile[];
  serviceState: ServiceStatus['service_state'];
  running: boolean;
  startTimeEpoch: number;
  rx: number;
  tx: number;
  lastConn: number;
  lastRx: number;
  lastTx: number;
  logs: string[];
  udpDebugLogs: string[];
} = {
  main: initialParsed.main,
  profiles: initialParsed.profiles,
  serviceState: 'STOPPED',
  running: false,
  startTimeEpoch: 0,
  rx: 0,
  tx: 0,
  lastConn: 0,
  lastRx: 0,
  lastTx: 0,
  logs: [
    `${timestamp()} Passwall-SSH v${coreMatrixCache.version} web console initialized (Node.js runtime).`,
    `${timestamp()} Loaded ${initialParsed.profiles.length} profile(s) from package/passwall-ssh/files/etc/config/passwall-ssh.`,
    `${timestamp()} Indexed ${coreMatrixCache.artifacts.length} OpenWrt core artifacts across ${coreMatrixCache.openwrtVersions.join(', ')} (${coreMatrixCache.architectures.length} architectures).`,
    `${timestamp()} Note: Native OpenWrt tun0/kernel binaries are represented in simulation mode inside this container.`,
  ],
  udpDebugLogs: [],
};

function appendLog(line: string) {
  state.logs.push(`${timestamp()} ${line}`);
  if (state.logs.length > 300) {
    state.logs.splice(0, state.logs.length - 300);
  }
}

function appendUdpLog(line: string) {
  state.udpDebugLogs.push(`${timestamp()} [udp-custom] ${line}`);
  if (state.udpDebugLogs.length > 100) {
    state.udpDebugLogs.splice(0, state.udpDebugLogs.length - 100);
  }
}

function getActiveProfile(): TunnelProfile | undefined {
  return state.profiles.find((p) => p.id === state.main.selected_profile);
}

function stopTunnel() {
  if (state.running && state.startTimeEpoch > 0) {
    const duration = Math.max(0, Math.floor(Date.now() / 1000) - state.startTimeEpoch);
    state.lastConn = duration;
    state.lastRx = state.rx;
    state.lastTx = state.tx;
  }
  state.serviceState = 'STOPPING';
  state.running = false;
  state.startTimeEpoch = 0;
  state.rx = 0;
  state.tx = 0;
  state.serviceState = 'STOPPED';
  appendLog('Service stopped. Released simulated tun0 interface and firewall rules.');
}

function startTunnel(profile: TunnelProfile) {
  state.serviceState = 'STARTING';
  state.main.transport_mode = profile.type;
  appendLog(`Starting Passwall-SSH in ${profile.type.toUpperCase()} mode using profile "${profile.alias}"...`);

  if (profile.type === 'ssh') {
    const endpoint = `${profile.host || 'unset'}:${profile.host_port || '443'}`;
    appendLog(`passwall-ssh-core: TLS=${profile.tls_type || 'None'} Proxy=${profile.proxy_type || 'None'} Endpoint=${endpoint} (hostkey_pin=${state.main.hostkey_pin ? 1 : 0}, allow_insecure=${state.main.allow_insecure ? 1 : 0})`);
    appendLog(`DNS resolver configured: ${state.main.dns_proto} -> ${state.main.dns_proto === 'DoH' || state.main.dns_proto === 'DoH3' ? state.main.dns_url : state.main.dns_ip}`);
  } else if (profile.type === 'slowdns') {
    appendLog(`dnstt-client: resolver=${profile.dns_resolver || '1.1.1.1'} qtype=${profile.type_dns || 'AUTO'} domain=${profile.dnstt_domain || 'unset'} (IPv4 UDP DNS tunnel)`);
  } else {
    appendLog(`udp-custom: server=${profile.server || 'unset'} ports=${profile.ports || '1-65535'} sni=${profile.uc_sni || profile.server || 'unset'} (allow_insecure=${state.main.udp_allow_insecure ? 1 : 0})`);
    appendUdpLog(`QUIC transport initialized: send_bps=${profile.send_bps || '2500000'} recv_bps=${profile.recv_bps || '1875000'} stream_win=${profile.receive_window_mib || '16'}MiB conn_win=${profile.connection_receive_window_mib || '40'}MiB`);
    appendUdpLog(`UDP idle timeout=${profile.udp_idle_timeout_sec || '30'}s disable_pmtud=${profile.disable_pmtud ? 1 : 0}`);
  }

  state.startTimeEpoch = Math.floor(Date.now() / 1000);
  state.rx = 14820;
  state.tx = 6410;
  state.running = true;
  state.serviceState = 'RUNNING';
  appendLog('Simulated tunnel ready (badvpn-tun2socks bound to tun0).');
}

function buildStatus(): ServiceStatus {
  if (state.running) {
    // Advance realistic simulated RX/TX traffic counters on each status poll
    state.rx += Math.floor(12000 + Math.random() * 68000);
    state.tx += Math.floor(4000 + Math.random() * 24000);
  }
  const active = getActiveProfile();
  return {
    core: state.running ? '1' : '0',
    active_profile: active ? active.alias : 'No Profile',
    active_profile_id: active ? active.id : '',
    rx: state.rx,
    tx: state.tx,
    start_time: state.startTimeEpoch,
    last_conn: state.lastConn,
    last_rx: state.lastRx,
    last_tx: state.lastTx,
    service_state: state.serviceState,
    local_ip_info: getLocalIpInfo(),
    active_mode: active ? active.type : state.main.transport_mode,
  };
}

const ALLOWED_CHECK_HOSTS = new Set([
  'https://www.google.com',
  'https://www.github.com',
  'https://www.youtube.com',
]);

async function createApp() {
  const app = express();
  app.use(express.json());

  app.get('/api/state', (_req, res) => {
    res.json({
      main: state.main,
      profiles: sortProfiles(state.profiles),
      status: buildStatus(),
    });
  });

  app.put('/api/main', (req, res) => {
    const body = req.body ?? {};
    const selectedId = typeof body.selected_profile === 'string' ? body.selected_profile : state.main.selected_profile;
    const targetProfile = state.profiles.find((p) => p.id === selectedId);
    const requestedEnabled = Boolean(body.enabled);

    if (requestedEnabled && !targetProfile) {
      res.status(400).json({ error: 'Select a valid profile before enabling the tunnel.' });
      return;
    }

    state.main = {
      enabled: requestedEnabled,
      selected_profile: targetProfile ? targetProfile.id : '',
      transport_mode: targetProfile ? targetProfile.type : normalizeMode(body.transport_mode ?? state.main.transport_mode),
      hostkey_pin: body.hostkey_pin !== undefined ? Boolean(body.hostkey_pin) : state.main.hostkey_pin,
      allow_insecure: body.allow_insecure !== undefined ? Boolean(body.allow_insecure) : state.main.allow_insecure,
      udp_allow_insecure:
        body.udp_allow_insecure !== undefined ? Boolean(body.udp_allow_insecure) : state.main.udp_allow_insecure,
      debug_log: body.debug_log !== undefined ? Boolean(body.debug_log) : state.main.debug_log,
      dns_proto: normalizeDnsProto(body.dns_proto ?? state.main.dns_proto),
      dns_ip: String(body.dns_ip ?? state.main.dns_ip).trim() || '1.1.1.1',
      dns_url: String(body.dns_url ?? state.main.dns_url).trim() || 'cloudflare-dns.com/dns-query',
    };

    if (state.main.enabled && targetProfile) {
      if (state.running) stopTunnel();
      startTunnel(targetProfile);
    } else {
      if (state.running) stopTunnel();
      else appendLog('Configuration saved (service remains stopped).');
    }

    res.json({
      main: state.main,
      profiles: sortProfiles(state.profiles),
      status: buildStatus(),
    });
  });

  app.post('/api/profiles', (req, res) => {
    try {
      const id = 'p_' + crypto.randomBytes(4).toString('hex');
      const profile = sanitizeAndNormalizeProfile(req.body ?? {}, id);
      state.profiles.push(profile);
      appendLog(`Created profile "${profile.alias}" (${profile.type}).`);
      res.status(201).json({ profile, profiles: sortProfiles(state.profiles) });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid profile data.' });
    }
  });

  app.put('/api/profiles/:id', (req, res) => {
    const { id } = req.params;
    const idx = state.profiles.findIndex((p) => p.id === id);
    if (idx === -1) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    try {
      const updated = sanitizeAndNormalizeProfile(req.body ?? {}, id);
      state.profiles[idx] = updated;
      if (state.main.selected_profile === id) {
        state.main.transport_mode = updated.type;
      }
      appendLog(`Updated profile "${updated.alias}" (${updated.type}).`);
      res.json({ profile: updated, profiles: sortProfiles(state.profiles), main: state.main });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid profile data.' });
    }
  });

  app.delete('/api/profiles/:id', (req, res) => {
    const { id } = req.params;
    const idx = state.profiles.findIndex((p) => p.id === id);
    if (idx === -1) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const [removed] = state.profiles.splice(idx, 1);
    if (state.main.selected_profile === id) {
      state.main.selected_profile = '';
      state.main.enabled = false;
      if (state.running) stopTunnel();
    }
    appendLog(`Deleted profile "${removed.alias}".`);
    res.json({ main: state.main, profiles: sortProfiles(state.profiles), status: buildStatus() });
  });

  app.get('/api/check_services', (_req, res) => {
    res.json(buildStatus());
  });

  app.get('/api/check_conn', async (req, res) => {
    const host = String(req.query.host ?? '');
    if (!ALLOWED_CHECK_HOSTS.has(host)) {
      res.status(400).json({ ok: false, error: 'Host not permitted.' });
      return;
    }
    const start = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    try {
      await fetch(host, { method: 'HEAD', signal: controller.signal, redirect: 'manual' });
      const ms = Math.max(1, Date.now() - start);
      res.json({ ok: true, ms });
    } catch {
      res.json({ ok: false, ms: null });
    } finally {
      clearTimeout(timer);
    }
  });

  app.get('/api/check_ip', (_req, res) => {
    if (!state.running) {
      res.json({ ip: 'Offline', flag: 'unknown' });
      return;
    }
    const active = getActiveProfile();
    const modeLabel =
      active?.type === 'slowdns'
        ? 'SlowDNS Tunnel (Simulated)'
        : active?.type === 'udpcustom'
          ? 'UDP Custom QUIC (Simulated)'
          : 'SSH HTTP/TLS (Simulated)';
    res.json({
      ip: '127.0.0.1',
      country: 'Local Sandbox',
      isp: modeLabel,
      flag: 'un',
      simulated: true,
    });
  });

  app.get('/api/log', (_req, res) => {
    const active = getActiveProfile();
    const activeMode = active ? active.type : state.main.transport_mode;
    const includeUdp = state.main.debug_log && activeMode === 'udpcustom' && state.udpDebugLogs.length > 0;
    const lines = includeUdp
      ? [...state.logs, '', 'UDP Custom core output (last 100 lines):', ...state.udpDebugLogs]
      : state.logs;
    res.json({ lines });
  });

  app.post('/api/clear_log', (_req, res) => {
    state.logs = [];
    state.udpDebugLogs = [];
    res.json({ ok: true });
  });

  app.get('/api/app_info', (_req, res) => {
    res.json({
      arch: `${os.platform()}-${os.arch()}`,
      version: coreMatrixCache.version,
      os_ver: process.version,
      fw_ver: `Node.js ${process.version.replace(/^v/, '')} Web Runtime`,
      openwrt_versions: coreMatrixCache.openwrtVersions,
      architectures: coreMatrixCache.architectures,
      artifact_count: coreMatrixCache.artifacts.length,
    });
  });

  app.get('/api/update_status', (_req, res) => {
    res.json({
      has_update: false,
      current_version: coreMatrixCache.version,
      message: 'In-app binary updates apply to OpenWrt routers only. Running latest imported repository version.',
    });
  });

  app.get('/api/core_matrix', (_req, res) => {
    res.json(coreMatrixCache);
  });

  app.get('/api/uci_export', (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(serializeUciConfig(state.main, state.profiles));
  });

  const distDir = path.join(__dirname, 'dist');
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(distDir);

  if (isProd) {
    app.use(express.static(distDir));
    app.use((req, res, next) => {
      if (req.path.startsWith('/api/')) {
        next();
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, HOST, () => {
    console.log(`Passwall-SSH web console listening on http://${HOST}:${PORT}`);
  });
}

createApp().catch((err) => {
  console.error('Failed to start Passwall-SSH server:', err);
  process.exit(1);
});
