export type TunnelMode = 'ssh' | 'slowdns' | 'udpcustom';

export type DnsProto = 'UDP' | 'TCP' | 'DoT' | 'DoH' | 'DoQ' | 'DoH3';

export type SlowDnsQtype = 'AUTO' | 'NS' | 'TXT' | 'MX' | 'CNAME' | 'NULL' | 'SRV';

export type SshProxyType = 'None' | 'HTTP';

export type SshTlsType = 'None' | 'TLS';

export interface MainConfig {
  enabled: boolean;
  dns_proto: DnsProto;
  dns_ip: string;
  dns_url: string;
  transport_mode: TunnelMode;
  selected_profile: string;
  hostkey_pin: boolean;
  allow_insecure: boolean;
  udp_allow_insecure: boolean;
  debug_log: boolean;
}

export interface TunnelProfile {
  id: string;
  type: TunnelMode;
  alias: string;
  username: string;
  password: string;
  // SSH HTTP / TLS fields
  host?: string;
  host_port?: string;
  proxy_type?: SshProxyType;
  proxy?: string;
  proxy_port?: string;
  tls_type?: SshTlsType;
  sni?: string;
  udpgw_port?: string;
  payload?: string;
  // SlowDNS fields
  dns_resolver?: string;
  type_dns?: SlowDnsQtype;
  dnstt_domain?: string;
  dnstt_server_public_key?: string;
  // UDP Custom fields
  server?: string;
  ports?: string;
  uc_sni?: string;
  send_bps?: string;
  recv_bps?: string;
  receive_window_mib?: string;
  connection_receive_window_mib?: string;
  udp_idle_timeout_sec?: string;
  disable_pmtud?: boolean;
}

export interface ServiceStatus {
  core: '0' | '1';
  active_profile: string;
  active_profile_id: string;
  rx: number;
  tx: number;
  start_time: number;
  last_conn: number;
  last_rx: number;
  last_tx: number;
  service_state: 'STOPPED' | 'STARTING' | 'RUNNING' | 'STOPPING';
  local_ip_info: string;
  active_mode: TunnelMode;
}

export interface AppStateResponse {
  main: MainConfig;
  profiles: TunnelProfile[];
  status: ServiceStatus;
}

export interface IpInfoResponse {
  ip: string;
  country?: string;
  isp?: string;
  flag: string;
  simulated?: boolean;
}

export interface AppInfoResponse {
  arch: string;
  version: string;
  os_ver: string;
  fw_ver: string;
  openwrt_versions: string[];
  architectures: string[];
  artifact_count: number;
}

export interface UpdateStatusResponse {
  has_update: boolean;
  current_version: string;
  latest_version?: string;
  message: string;
}

export interface CoreArtifact {
  sha256: string;
  openwrtVersion: string;
  arch: string;
  path: string;
  sizeBytes: number;
}

export interface CoreMatrixResponse {
  version: string;
  openwrtVersions: string[];
  architectures: string[];
  artifacts: CoreArtifact[];
}
