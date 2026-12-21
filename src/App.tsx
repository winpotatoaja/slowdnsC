import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  Globe,
  Moon,
  Pencil,
  Plus,
  Send,
  Sun,
  Trash2,
} from 'lucide-react';
import type {
  AppInfoResponse,
  AppStateResponse,
  DnsProto,
  IpInfoResponse,
  MainConfig,
  ServiceStatus,
  TunnelMode,
  TunnelProfile,
  UpdateStatusResponse,
} from './types';
import { formatBytes, formatSeconds, modeLabel, typeShortLabel } from './utils/format';
import { ProfileModal } from './components/ProfileModal';

const DNS_IP_PRESETS = [
  { value: '1.1.1.1', label: '1.1.1.1 (Cloudflare)' },
  { value: '8.8.8.8', label: '8.8.8.8 (Google)' },
  { value: '9.9.9.9', label: '9.9.9.9 (Quad9)' },
];

const DNS_URL_PRESETS = [
  { value: 'cloudflare-dns.com/dns-query', label: 'Cloudflare' },
  { value: 'dns.google/dns-query', label: 'Google' },
  { value: 'dns.quad9.net/dns-query', label: 'Quad9' },
];

type TabKey = 'main' | 'dns' | 'config' | 'update' | 'log';

type ConnState = { label: string; kind: 'idle' | 'checking' | 'ok' | 'warn' | 'fail' };

const INITIAL_MAIN: MainConfig = {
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

const INITIAL_STATUS: ServiceStatus = {
  core: '0',
  active_profile: 'No Profile',
  active_profile_id: '',
  rx: 0,
  tx: 0,
  start_time: 0,
  last_conn: 0,
  last_rx: 0,
  last_tx: 0,
  service_state: 'STOPPED',
  local_ip_info: 'Detecting...',
  active_mode: 'ssh',
};

export default function App() {
  const [main, setMain] = useState<MainConfig>(INITIAL_MAIN);
  const [profiles, setProfiles] = useState<TunnelProfile[]>([]);
  const [status, setStatus] = useState<ServiceStatus>(INITIAL_STATUS);
  const [activeTab, setActiveTab] = useState<TabKey>('main');
  const [tunnelFilter, setTunnelFilter] = useState<TunnelMode>('ssh');
  const [outerTheme, setOuterTheme] = useState<'dark' | 'light'>('dark');
  const [ipInfo, setIpInfo] = useState<IpInfoResponse>({ ip: 'Offline', flag: 'unknown' });
  const [connChecks, setConnChecks] = useState<Record<string, ConnState>>({
    google: { label: 'Touch to Check', kind: 'idle' },
    github: { label: 'Touch to Check', kind: 'idle' },
    youtube: { label: 'Touch to Check', kind: 'idle' },
  });
  const [elapsedSec, setElapsedSec] = useState(0);
  const [logs, setLogs] = useState<string[]>([]);
  const [appInfo, setAppInfo] = useState<AppInfoResponse | null>(null);
  const [updateStatus, setUpdateStatus] = useState<UpdateStatusResponse | null>(null);

  const [savingMain, setSavingMain] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [copiedLog, setCopiedLog] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<TunnelProfile | null>(null);

  const [dnsIpCustom, setDnsIpCustom] = useState(false);
  const [dnsUrlCustom, setDnsUrlCustom] = useState(false);

  const logEndRef = useRef<HTMLDivElement | null>(null);

  const showNotice = useCallback((kind: 'ok' | 'err', text: string) => {
    setFeedback({ kind, text });
    setTimeout(() => {
      setFeedback((prev) => (prev?.text === text ? null : prev));
    }, 3500);
  }, []);

  const fetchIp = useCallback(async () => {
    setIpInfo({ ip: 'Loading...', flag: 'unknown' });
    try {
      const res = await fetch('/api/check_ip');
      const data: IpInfoResponse = await res.json();
      setIpInfo(data);
    } catch {
      setIpInfo({ ip: 'Offline', flag: 'unknown' });
    }
  }, []);

  const fetchLog = useCallback(async () => {
    try {
      const res = await fetch('/api/log');
      const data: { lines: string[] } = await res.json();
      setLogs(data.lines || []);
    } catch {
      // ignore transient poll errors
    }
  }, []);

  const loadInitial = useCallback(async () => {
    try {
      const res = await fetch('/api/state');
      const data: AppStateResponse = await res.json();
      setMain(data.main);
      setProfiles(data.profiles);
      setStatus(data.status);
      setDnsIpCustom(!DNS_IP_PRESETS.some((p) => p.value === data.main.dns_ip));
      setDnsUrlCustom(!DNS_URL_PRESETS.some((p) => p.value === data.main.dns_url));
      const selected = data.profiles.find((p) => p.id === data.main.selected_profile);
      setTunnelFilter(selected?.type || data.main.transport_mode || 'ssh');
      if (data.status.core === '1') {
        fetchIp();
      } else {
        setIpInfo({ ip: 'Offline', flag: 'unknown' });
      }
    } catch {
      showNotice('err', 'Failed to load initial state from server.');
    }
  }, [fetchIp, showNotice]);

  useEffect(() => {
    loadInitial();
    fetch('/api/app_info')
      .then((r) => r.json())
      .then(setAppInfo)
      .catch(() => {});
    fetch('/api/update_status')
      .then((r) => r.json())
      .then(setUpdateStatus)
      .catch(() => {});
  }, [loadInitial]);

  // Poll service status every 3s (matches main.lua)
  useEffect(() => {
    const id = setInterval(async () => {
      try {
        const res = await fetch('/api/check_services');
        const next: ServiceStatus = await res.json();
        setStatus(next);
        if (next.core === '0') {
          setIpInfo((prev) => (prev.ip === 'Offline' ? prev : { ip: 'Offline', flag: 'unknown' }));
        }
      } catch {
        // ignore transient poll errors
      }
    }, 3000);
    return () => clearInterval(id);
  }, []);

  // Poll log when Log tab is active every 2s
  useEffect(() => {
    if (activeTab !== 'log') return;
    fetchLog();
    const id = setInterval(fetchLog, 2000);
    return () => clearInterval(id);
  }, [activeTab, fetchLog]);

  // Connection timer tick
  useEffect(() => {
    const tick = () => {
      if (status.core === '1' && status.start_time > 0) {
        setElapsedSec(Math.max(0, Math.floor(Date.now() / 1000) - status.start_time));
      } else {
        setElapsedSec(0);
      }
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, [status.core, status.start_time]);

  // Scroll log to bottom when new lines arrive
  useEffect(() => {
    if (activeTab === 'log') {
      logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [logs.length, activeTab]);

  const selectedProfile = useMemo(
    () => profiles.find((p) => p.id === main.selected_profile),
    [profiles, main.selected_profile]
  );

  const selectedMode: TunnelMode = selectedProfile?.type || tunnelFilter;

  // Hide DNS tab when mode is not SSH (matches main.lua)
  useEffect(() => {
    if (activeTab === 'dns' && selectedMode !== 'ssh') {
      setActiveTab('main');
    }
  }, [activeTab, selectedMode]);

  const filteredProfiles = useMemo(
    () => profiles.filter((p) => p.type === tunnelFilter),
    [profiles, tunnelFilter]
  );

  const handleTunnelFilterClick = (mode: TunnelMode) => {
    setTunnelFilter(mode);
    if (selectedProfile && selectedProfile.type !== mode) {
      setMain((prev) => ({ ...prev, selected_profile: '' }));
    }
  };

  const handleSaveApply = async () => {
    setSavingMain(true);
    try {
      const res = await fetch('/api/main', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...main,
          transport_mode: selectedMode,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showNotice('err', data.error || 'Failed to apply configuration.');
        return;
      }
      setMain(data.main);
      setProfiles(data.profiles);
      setStatus(data.status);
      if (data.status.core === '1') {
        fetchIp();
        showNotice('ok', `Tunnel started (${modeLabel(data.status.active_mode)}).`);
      } else {
        setIpInfo({ ip: 'Offline', flag: 'unknown' });
        showNotice('ok', 'Configuration saved.');
      }
    } catch {
      showNotice('err', 'Network error while applying configuration.');
    } finally {
      setSavingMain(false);
    }
  };

  const handleCheckConn = async (key: 'google' | 'github' | 'youtube', host: string) => {
    setConnChecks((prev) => ({ ...prev, [key]: { label: 'Checking...', kind: 'checking' } }));
    try {
      const res = await fetch(`/api/check_conn?host=${encodeURIComponent(host)}`);
      const data: { ok: boolean; ms: number | null } = await res.json();
      const ms = data.ms;
      if (data.ok && ms !== null) {
        setConnChecks((prev) => ({
          ...prev,
          [key]: { label: `${ms} ms`, kind: ms < 500 ? 'ok' : 'warn' },
        }));
      } else {
        setConnChecks((prev) => ({ ...prev, [key]: { label: 'FAILED', kind: 'fail' } }));
      }
    } catch {
      setConnChecks((prev) => ({ ...prev, [key]: { label: 'FAILED', kind: 'fail' } }));
    }
  };

  const handleSaveProfile = async (body: Partial<TunnelProfile>, id?: string) => {
    const url = id ? `/api/profiles/${encodeURIComponent(id)}` : '/api/profiles';
    const method = id ? 'PUT' : 'POST';
    const res = await fetch(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'Failed to save profile.');
    }
    setProfiles(data.profiles);
    if (data.main) setMain(data.main);
    showNotice('ok', id ? 'Profile updated.' : 'Profile added.');
  };

  const handleDeleteProfile = async (profile: TunnelProfile) => {
    try {
      const res = await fetch(`/api/profiles/${encodeURIComponent(profile.id)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) {
        showNotice('err', data.error || 'Failed to delete profile.');
        return;
      }
      setMain(data.main);
      setProfiles(data.profiles);
      setStatus(data.status);
      showNotice('ok', `Deleted profile "${profile.alias}".`);
    } catch {
      showNotice('err', 'Network error while deleting profile.');
    }
  };

  const handleClearLog = async () => {
    await fetch('/api/clear_log', { method: 'POST' });
    setLogs([]);
  };

  const handleCopyLog = () => {
    const text = logs.join('\n');
    navigator.clipboard?.writeText(text).then(() => {
      setCopiedLog(true);
      setTimeout(() => setCopiedLog(false), 1800);
    });
  };

  const isDark = outerTheme === 'dark';
  const isRunning = status.core === '1';
  const displayMode: TunnelMode = isRunning ? status.active_mode : selectedMode;

  const linkColor = '#5bc0de';
  const successColor = '#06BA06';
  const dangerColor = '#ff4c4c';
  const warningColor = '#FAAF00';
  const rxColor = '#1689d7';
  const txColor = '#FAAF00';
  const ispColor = '#C7AF0C';

  const connColor = (kind: ConnState['kind']) => {
    if (kind === 'ok') return successColor;
    if (kind === 'warn') return warningColor;
    if (kind === 'fail') return dangerColor;
    return linkColor;
  };

  const inputSurface = isDark
    ? 'border-[rgba(128,128,128,0.4)] bg-[#2b2b2b] text-[#e0e0e0] focus:border-[#1689d7]'
    : 'border-[#cccccc] bg-white text-[#333333] focus:border-[#1689d7]';

  const visibleTabs: { key: TabKey; label: string }[] = [
    { key: 'main', label: 'Main' },
    ...(selectedMode === 'ssh' ? [{ key: 'dns' as TabKey, label: 'DNS' }] : []),
    { key: 'config', label: 'Profile' },
    { key: 'update', label: 'App Update' },
    { key: 'log', label: 'Log' },
  ];

  const renderLogLine = (line: string, idx: number) => {
    const match = line.match(/^(\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\])(.*)$/);
    if (!match) {
      return (
        <div key={idx} className="whitespace-pre-wrap break-words">
          {line}
        </div>
      );
    }
    return (
      <div key={idx} className="whitespace-pre-wrap break-words">
        <span className="text-[#5bc0de]">{match[1]}</span>
        <span>{match[2]}</span>
      </div>
    );
  };

  return (
    <div
      className={`min-h-screen transition-colors duration-200 ${
        isDark ? 'bg-[#222222] text-[#e0e0e0]' : 'bg-[#ffffff] text-[#333333]'
      }`}
    >
      <div className="mx-auto max-w-6xl px-4 py-5 sm:px-6">
        {/* Preview-only outer LuCI theme switcher */}
        <div className="mb-3 flex flex-wrap items-center justify-end gap-2">
          <span className={`text-[11px] font-medium ${isDark ? 'text-[#9e9e9e]' : 'text-[#666666]'}`}>
            Tema LuCI:
          </span>
          <div className="inline-flex rounded-[4px] border border-[rgba(128,128,128,0.3)] p-0.5">
            <button
              type="button"
              onClick={() => setOuterTheme('light')}
              className={`inline-flex items-center gap-1 rounded-[3px] px-2.5 py-1 text-[11px] font-semibold transition ${
                !isDark
                  ? 'bg-[#1689d7] text-white'
                  : 'opacity-70 hover:opacity-100'
              }`}
            >
              <Sun className="h-3 w-3" />
              Bootstrap White
            </button>
            <button
              type="button"
              onClick={() => setOuterTheme('dark')}
              className={`inline-flex items-center gap-1 rounded-[3px] px-2.5 py-1 text-[11px] font-semibold transition ${
                isDark
                  ? 'bg-[#1689d7] text-white'
                  : 'opacity-70 hover:opacity-100'
              }`}
            >
              <Moon className="h-3 w-3" />
              Bootstrap Dark
            </button>
          </div>
        </div>

        {/* Page Heading */}
        <header className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <h1 className="text-2xl font-bold tracking-tight">Passwall-SSH</h1>
          {feedback && (
            <div
              className={`rounded-[4px] border px-3 py-1.5 text-xs font-semibold ${
                feedback.kind === 'ok'
                  ? 'border-[#06BA06]/50 bg-[#06BA06]/10 text-[#06BA06]'
                  : 'border-[#ff4c4c]/50 bg-[#ff4c4c]/10 text-[#ff4c4c]'
              }`}
            >
              {feedback.text}
            </div>
          )}
        </header>

        {/* Top Status Panel (.pw-panel & .pw-box from original main.lua) */}
        <section className="mb-[15px] grid grid-cols-1 gap-[15px] rounded-[4px] border border-[rgba(128,128,128,0.2)] bg-transparent p-[15px] sm:grid-cols-2 lg:grid-cols-4">
          <div className="flex min-w-0 items-center rounded-[4px] border border-[rgba(128,128,128,0.2)] bg-[rgba(128,128,128,0.05)] p-[15px]">
            <div className="mr-[15px] flex h-[35px] w-[35px] min-w-[35px] items-center justify-center">
              <Send className="h-7 w-7 fill-[#38bdf8] text-[#38bdf8]" />
            </div>
            <div className="flex min-w-0 flex-col">
              <span className="mb-1 text-[12px] font-bold opacity-70">CORE</span>
              <span
                className="break-words text-[14px] font-bold"
                style={{ color: isRunning ? successColor : dangerColor }}
              >
                {isRunning ? 'RUNNING' : 'NOT RUNNING'}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => handleCheckConn('google', 'https://www.google.com')}
            className="group flex min-w-0 cursor-pointer items-center rounded-[4px] border border-[rgba(128,128,128,0.2)] bg-[rgba(128,128,128,0.05)] p-[15px] text-left transition"
          >
            <div className="mr-[15px] flex h-[35px] w-[35px] min-w-[35px] items-center justify-center opacity-70 transition group-hover:scale-110 group-hover:opacity-100">
              <svg viewBox="0 0 24 24" className="h-7 w-7" aria-hidden="true">
                <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
                <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.70 23 12 23z" />
                <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" />
                <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.70 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.60 3.3-4.53 6.16-4.53z" />
              </svg>
            </div>
            <div className="flex min-w-0 flex-col">
              <span className="mb-1 text-[12px] font-bold opacity-70">Google</span>
              <span className="break-words text-[14px] font-bold" style={{ color: connColor(connChecks.google.kind) }}>
                {connChecks.google.label}
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => handleCheckConn('github', 'https://www.github.com')}
            className="group flex min-w-0 cursor-pointer items-center rounded-[4px] border border-[rgba(128,128,128,0.2)] bg-[rgba(128,128,128,0.05)] p-[15px] text-left transition"
          >
            <div className="mr-[15px] flex h-[35px] w-[35px] min-w-[35px] items-center justify-center opacity-70 transition group-hover:scale-110 group-hover:opacity-100">
              <svg viewBox="0 0 24 24" className="h-7 w-7 fill-[#111111]" aria-hidden="true">
                <path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.55 0-.27-.01-1.17-.02-2.12-3.2.7-3.88-1.36-3.88-1.36-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.71 1.26 3.37.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.02 11.02 0 0 1 5.79 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.12 3.05.74.81 1.18 1.83 1.18 3.09 0 4.41-2.69 5.38-5.25 5.67.41.36.78 1.06.78 2.14 0 1.55-.01 2.79-.01 3.17 0 .31.21.67.8.55C20.21 21.39 23.5 17.08 23.5 12 23.5 5.65 18.35.5 12 .5Z" />
              </svg>
            </div>
            <div className="flex min-w-0 flex-col">
              <span className="mb-1 text-[12px] font-bold opacity-70">Github</span>
              <span className="break-words text-[14px] font-bold" style={{ color: connColor(connChecks.github.kind) }}>
                {connChecks.github.label}
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => handleCheckConn('youtube', 'https://www.youtube.com')}
            className="group flex min-w-0 cursor-pointer items-center rounded-[4px] border border-[rgba(128,128,128,0.2)] bg-[rgba(128,128,128,0.05)] p-[15px] text-left transition"
          >
            <div className="mr-[15px] flex h-[35px] w-[35px] min-w-[35px] items-center justify-center opacity-70 transition group-hover:scale-110 group-hover:opacity-100">
              <svg viewBox="0 0 24 24" className="h-7 w-7 fill-[#ff0000]" aria-hidden="true">
                <path d="M21.58 6.55c-.23-.86-.91-1.54-1.77-1.77C18.25 4.33 12 4.33 12 4.33s-6.25 0-7.81.45c-.86.23-1.54.91-1.77 1.77C2 8.11 2 12 2 12s0 3.89.42 5.45c.23.86.91 1.54 1.77 1.77 1.56.45 7.81.45 7.81.45s6.25 0 7.81-.45c.86-.23 1.54-.91 1.77-1.77.42-1.56.42-5.45.42-5.45s0-3.89-.42-5.45zM9.99 15.5v-7l6.5 3.5-6.5 3.5z" />
              </svg>
            </div>
            <div className="flex min-w-0 flex-col">
              <span className="mb-1 text-[12px] font-bold opacity-70">Youtube</span>
              <span className="break-words text-[14px] font-bold" style={{ color: connColor(connChecks.youtube.kind) }}>
                {connChecks.youtube.label}
              </span>
            </div>
          </button>
        </section>

        {/* Widget IP (.status-bar from original main.lua) */}
        <div className="mb-[15px] flex items-center justify-center rounded-[4px] border border-[rgba(128,128,128,0.2)] bg-[rgba(128,128,128,0.05)] px-[15px] py-[10px]">
          <div className="flex flex-wrap items-center justify-center gap-3 text-[14px] font-bold">
            <Globe
              className={`h-5 w-5 ${ipInfo.ip === 'Loading...' ? 'spin-anim' : ''}`}
              style={{
                color: ipInfo.ip === 'Offline' || ipInfo.ip === 'Loading...' ? dangerColor : successColor,
              }}
            />
            {ipInfo.ip === 'Offline' || ipInfo.ip === 'Loading...' ? (
              <span style={{ color: dangerColor }}>{ipInfo.ip}</span>
            ) : (
              <>
                <span style={{ color: successColor }}>{ipInfo.ip}</span>
                <span className="font-normal opacity-50">|</span>
                <span>{ipInfo.country || 'Unknown'}</span>
                <span className="font-normal opacity-50">|</span>
                <span style={{ color: ispColor }}>{ipInfo.isp || 'Unknown'}</span>
              </>
            )}
          </div>
        </div>

        {/* Stats Widget (.status-bar from original main.lua) */}
        <div className="mb-[15px] grid grid-cols-1 items-center gap-[10px] rounded-[4px] border border-[rgba(128,128,128,0.2)] bg-[rgba(128,128,128,0.05)] px-[15px] py-[10px] text-center md:grid-cols-3 md:text-left">
          <div className="flex flex-col gap-[3px]">
            <div className="text-[13px] font-bold">
              <span>Connection Time: </span>
              <span style={{ color: successColor }}>{formatSeconds(elapsedSec)}</span>
            </div>
            <div className="text-[12px] opacity-80">
              <span>Last Connection Time : </span>
              <span>{formatSeconds(status.last_conn)}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-center gap-1.5 text-[16px]">
            <span className="font-bold">{status.active_profile}</span>
            <span className="opacity-60">:</span>
            <span
              className="font-bold"
              style={{ color: isRunning ? successColor : dangerColor }}
            >
              {isRunning ? 'Connected' : 'Disconnected'}
            </span>
          </div>

          <div className="flex flex-col gap-[3px] md:items-end">
            <div className="flex justify-center gap-[15px] text-[13px] font-bold md:justify-end">
              <span>
                <span style={{ color: rxColor }}>↓ RX:</span> {formatBytes(status.rx)}
              </span>
              <span>
                <span style={{ color: txColor }}>↑ TX:</span> {formatBytes(status.tx)}
              </span>
            </div>
            <div className="flex justify-center gap-[15px] text-[12px] opacity-80 md:justify-end">
              <span>Last RX: {formatBytes(status.last_rx)}</span>
              <span>Last TX: {formatBytes(status.last_tx)}</span>
            </div>
          </div>
        </div>

        {/* Local IP & Tunnel Mode Strip (.pw-info-strip from original main.lua) */}
        <div className="mb-[14px] flex flex-wrap items-center justify-between gap-[10px] rounded-[5px] border border-[rgba(128,128,128,0.22)] bg-[rgba(128,128,128,0.04)] px-[15px] py-[10px] text-[13px] font-bold">
          <div className="flex items-center gap-[5px]">
            <span>Local IP :</span>
            <span style={{ color: warningColor }}>{status.local_ip_info}</span>
          </div>
          <div className="flex items-center gap-[8px]">
            <span>Tunnel Mode :</span>
            <span className="inline-flex items-center rounded-full border border-[rgba(22,137,215,0.35)] bg-[rgba(22,137,215,0.14)] px-[10px] py-[3px] text-[12px] font-bold text-[#1689d7]">
              {modeLabel(displayMode)}
            </span>
          </div>
          <div className="hidden w-32 md:block" />
        </div>

        {/* Classic LuCI Tabs (.cbi-tabmenu from original main.lua) */}
        <div className="mb-4 flex flex-wrap gap-[3px]">
          {visibleTabs.map((tab) => {
            const active = activeTab === tab.key;
            return (
              <button
                key={tab.key}
                type="button"
                onClick={() => setActiveTab(tab.key)}
                className={`rounded-t-[4px] border border-[rgba(128,128,128,0.25)] px-[14px] py-[8px] text-[13px] leading-[18px] transition ${
                  active
                    ? 'border-t-2 border-t-[#00AEFF] bg-transparent pt-[7px] font-semibold text-[#00AEFF]'
                    : 'bg-[rgba(128,128,128,0.06)] hover:bg-[rgba(128,128,128,0.12)]'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        {/* Tab Content (transparent, matching original main.lua) */}
        <main className="py-2">
          {/* MAIN TAB */}
          {activeTab === 'main' && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                <label className="text-sm font-semibold sm:text-right">Main switch</label>
                <label className="inline-flex cursor-pointer items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={main.enabled}
                    onChange={(e) => setMain((prev) => ({ ...prev, enabled: e.target.checked }))}
                    className="h-4 w-4"
                  />
                  <span>{main.enabled ? 'Enabled' : 'Disabled'}</span>
                </label>
              </div>

              <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                <label className="text-sm font-semibold sm:pt-1.5 sm:text-right">Tunnel</label>
                <div>
                  <div className="flex flex-wrap gap-[6px]" role="group" aria-label="Tunnel">
                    {(['ssh', 'slowdns', 'udpcustom'] as TunnelMode[]).map((mode) => {
                      const active = tunnelFilter === mode;
                      return (
                        <button
                          key={mode}
                          type="button"
                          onClick={() => handleTunnelFilterClick(mode)}
                          aria-pressed={active}
                          className={`min-h-[32px] rounded-[4px] border px-[12px] py-[6px] text-[12px] font-semibold transition ${
                            active
                              ? 'border-[#1689d7] bg-[#1689d7] text-white'
                              : 'border-[rgba(128,128,128,0.3)] bg-[rgba(128,128,128,0.06)] hover:border-[#1689d7] hover:bg-[rgba(22,137,215,0.1)]'
                          }`}
                        >
                          {modeLabel(mode)}
                        </button>
                      );
                    })}
                  </div>
                  {filteredProfiles.length === 0 && (
                    <p className="mt-[6px] text-[12px] text-[#d9822b]">
                      No {modeLabel(tunnelFilter)} profiles available. Add one in the Profile tab.
                    </p>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                <label className="text-sm font-semibold sm:text-right">Profile</label>
                <select
                  value={main.selected_profile}
                  onChange={(e) => setMain((prev) => ({ ...prev, selected_profile: e.target.value }))}
                  className={`w-full max-w-md rounded-[4px] border px-2.5 py-1.5 text-sm focus:outline-none ${inputSurface}`}
                >
                  <option value="">-- Select Profile --</option>
                  {filteredProfiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      [{p.type === 'slowdns' ? 'SlowDNS' : p.type === 'udpcustom' ? 'UDP' : 'SSH'}] {p.alias}
                    </option>
                  ))}
                </select>
              </div>

              {selectedMode === 'ssh' && (
                <>
                  <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                    <label className="text-sm font-semibold sm:pt-0.5 sm:text-right">
                      SSH Host Pinned
                    </label>
                    <label className="inline-flex cursor-pointer items-start gap-2 text-sm">
                      <input
                        type="checkbox"
                        checked={main.hostkey_pin}
                        onChange={(e) =>
                          setMain((prev) => ({ ...prev, hostkey_pin: e.target.checked }))
                        }
                        className="mt-0.5 h-4 w-4"
                      />
                      <span className="opacity-80">
                        Verify the SSH server host key fingerprint to protect against Man-in-the-Middle (MITM) attacks.
                      </span>
                    </label>
                  </div>

                  <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                    <label className="text-sm font-semibold sm:pt-0.5 sm:text-right">
                      Allow Insecure
                    </label>
                    <label className="inline-flex cursor-pointer items-start gap-2 text-sm">
                      <input
                        type="checkbox"
                        checked={main.allow_insecure}
                        onChange={(e) =>
                          setMain((prev) => ({ ...prev, allow_insecure: e.target.checked }))
                        }
                        className="mt-0.5 h-4 w-4"
                      />
                      <span className="opacity-80">
                        Skip TLS certificate verification when connecting over TLS (enable only for self-signed or mismatched certificates).
                      </span>
                    </label>
                  </div>
                </>
              )}

              {selectedMode === 'udpcustom' && (
                <>
                  <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                    <label className="text-sm font-semibold sm:pt-0.5 sm:text-right">
                      Allow Insecure
                    </label>
                    <label className="inline-flex cursor-pointer items-start gap-2 text-sm">
                      <input
                        type="checkbox"
                        checked={main.udp_allow_insecure}
                        onChange={(e) =>
                          setMain((prev) => ({ ...prev, udp_allow_insecure: e.target.checked }))
                        }
                        className="mt-0.5 h-4 w-4"
                      />
                      <span className="opacity-80">
                        Skip TLS/QUIC certificate verification for UDP Custom (enable only for self-signed or mismatched certificates).
                      </span>
                    </label>
                  </div>

                  <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                    <label className="text-sm font-semibold sm:pt-0.5 sm:text-right">
                      Debug Logging
                    </label>
                    <label className="inline-flex cursor-pointer items-start gap-2 text-sm">
                      <input
                        type="checkbox"
                        checked={main.debug_log}
                        onChange={(e) =>
                          setMain((prev) => ({ ...prev, debug_log: e.target.checked }))
                        }
                        className="mt-0.5 h-4 w-4"
                      />
                      <span className="opacity-80">
                        Show detailed UDP Custom diagnostic output in the LuCI Log tab. Keep disabled during normal use.
                      </span>
                    </label>
                  </div>
                </>
              )}
            </div>
          )}

          {/* DNS TAB (SSH mode only) */}
          {activeTab === 'dns' && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                <label className="text-sm font-semibold sm:text-right">DNS Protocol</label>
                <select
                  value={main.dns_proto}
                  onChange={(e) =>
                    setMain((prev) => ({ ...prev, dns_proto: e.target.value as DnsProto }))
                  }
                  className={`w-full max-w-md rounded-[4px] border px-2.5 py-1.5 text-sm focus:outline-none ${inputSurface}`}
                >
                  <option value="UDP">UDP</option>
                  <option value="TCP">TCP</option>
                  <option value="DoT">DoT (TLS)</option>
                  <option value="DoH">DoH (HTTPS)</option>
                  <option value="DoQ">QUIC (DoQ)</option>
                  <option value="DoH3">HTTP/3 (DoH3)</option>
                </select>
              </div>

              {main.dns_proto === 'DoH' || main.dns_proto === 'DoH3' ? (
                <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                  <label className="text-sm font-semibold sm:pt-1.5 sm:text-right">
                    DNS Server :
                  </label>
                  <div className="max-w-md space-y-2">
                    <select
                      value={
                        dnsUrlCustom || !DNS_URL_PRESETS.some((p) => p.value === main.dns_url)
                          ? '__custom__'
                          : main.dns_url
                      }
                      onChange={(e) => {
                        const val = e.target.value;
                        if (val === '__custom__') {
                          setDnsUrlCustom(true);
                        } else {
                          setDnsUrlCustom(false);
                          setMain((prev) => ({ ...prev, dns_url: val }));
                        }
                      }}
                      className={`w-full rounded-[4px] border px-2.5 py-1.5 text-sm focus:outline-none ${inputSurface}`}
                    >
                      {DNS_URL_PRESETS.map((preset) => (
                        <option key={preset.value} value={preset.value}>
                          {preset.label}
                        </option>
                      ))}
                      <option value="__custom__">-- custom --</option>
                    </select>
                    {(dnsUrlCustom || !DNS_URL_PRESETS.some((p) => p.value === main.dns_url)) && (
                      <input
                        type="text"
                        value={main.dns_url}
                        onChange={(e) => setMain((prev) => ({ ...prev, dns_url: e.target.value }))}
                        placeholder="cloudflare-dns.com/dns-query"
                        className={`w-full rounded-[4px] border px-2.5 py-1.5 text-sm focus:outline-none ${inputSurface}`}
                      />
                    )}
                    <p className="text-xs opacity-70">Select from the list or enter manually</p>
                  </div>
                </div>
              ) : (
                <div className="grid grid-cols-1 items-start gap-2 sm:grid-cols-[200px_1fr] sm:gap-4">
                  <label className="text-sm font-semibold sm:pt-1.5 sm:text-right">
                    DNS Server :
                  </label>
                  <div className="max-w-md space-y-2">
                    <select
                      value={
                        dnsIpCustom || !DNS_IP_PRESETS.some((p) => p.value === main.dns_ip)
                          ? '__custom__'
                          : main.dns_ip
                      }
                      onChange={(e) => {
                        const val = e.target.value;
                        if (val === '__custom__') {
                          setDnsIpCustom(true);
                        } else {
                          setDnsIpCustom(false);
                          setMain((prev) => ({ ...prev, dns_ip: val }));
                        }
                      }}
                      className={`w-full rounded-[4px] border px-2.5 py-1.5 text-sm focus:outline-none ${inputSurface}`}
                    >
                      {DNS_IP_PRESETS.map((preset) => (
                        <option key={preset.value} value={preset.value}>
                          {preset.label}
                        </option>
                      ))}
                      <option value="__custom__">-- custom --</option>
                    </select>
                    {(dnsIpCustom || !DNS_IP_PRESETS.some((p) => p.value === main.dns_ip)) && (
                      <input
                        type="text"
                        value={main.dns_ip}
                        onChange={(e) => setMain((prev) => ({ ...prev, dns_ip: e.target.value }))}
                        placeholder="1.1.1.1"
                        className={`w-full rounded-[4px] border px-2.5 py-1.5 text-sm focus:outline-none ${inputSurface}`}
                      />
                    )}
                    <p className="text-xs opacity-70">Select from the list or enter manually</p>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* PROFILE TAB */}
          {activeTab === 'config' && (
            <div>
              <div className="mb-3">
                <button
                  type="button"
                  onClick={() => {
                    setEditingProfile(null);
                    setModalOpen(true);
                  }}
                  className="inline-flex items-center gap-1 rounded-[3px] border border-[#1689d7] bg-[#1689d7] px-[14px] py-1.5 text-[13px] font-semibold text-white transition hover:bg-[#0875bd]"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add
                </button>
              </div>

              <div className="overflow-x-auto rounded-[4px]">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-[rgba(128,128,128,0.2)] bg-[rgba(128,128,128,0.1)] text-[13px] font-bold">
                      <th className="p-[12px]">Type</th>
                      <th className="p-[12px]">Name</th>
                      <th className="p-[12px]">Address</th>
                      <th className="p-[12px]">Port / Info</th>
                      <th className="p-[12px]">Username</th>
                      <th className="p-[12px] text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {profiles.length === 0 && (
                      <tr>
                        <td colSpan={6} className="p-6 text-center text-sm opacity-70">
                          No profiles configured. Click Add to create one.
                        </td>
                      </tr>
                    )}
                    {profiles.map((p) => {
                      const address =
                        p.type === 'slowdns'
                          ? p.dnstt_domain || '-'
                          : p.type === 'udpcustom'
                            ? p.server || '-'
                            : p.host || '-';
                      const portInfo =
                        p.type === 'slowdns'
                          ? p.dns_resolver || '1.1.1.1'
                          : p.type === 'udpcustom'
                            ? p.ports || '1-65535'
                            : p.host_port || '-';
                      return (
                        <tr
                          key={p.id}
                          className="border-b border-[rgba(128,128,128,0.2)] hover:bg-[rgba(128,128,128,0.05)]"
                        >
                          <td className="p-[12px] whitespace-nowrap font-semibold">
                            {typeShortLabel(p.type)}
                          </td>
                          <td className="p-[12px] font-semibold">{p.alias}</td>
                          <td className="p-[12px] font-mono text-xs">{address}</td>
                          <td className="p-[12px] font-mono text-xs">{portInfo}</td>
                          <td className="p-[12px] text-xs">{p.username || '-'}</td>
                          <td className="p-[12px]">
                            <div className="flex justify-end gap-1.5">
                              <button
                                type="button"
                                onClick={() => {
                                  setEditingProfile(p);
                                  setModalOpen(true);
                                }}
                                className="inline-flex items-center gap-1 rounded-[3px] border border-[#1689d7] bg-[#1689d7] px-2.5 py-1 text-xs font-semibold text-white transition hover:bg-[#0875bd]"
                              >
                                <Pencil className="h-3 w-3" />
                                Edit
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDeleteProfile(p)}
                                className="inline-flex items-center gap-1 rounded-[3px] border border-[#d9534f] bg-[#d9534f] px-2.5 py-1 text-xs font-semibold text-white transition hover:bg-[#c9302c]"
                              >
                                <Trash2 className="h-3 w-3" />
                                Delete
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* APP UPDATE TAB (.update-card from original main.lua) */}
          {activeTab === 'update' && (
            <div className="mt-[15px] flex max-w-[650px] flex-col gap-[15px] rounded-[6px] border border-[rgba(128,128,128,0.2)] bg-[rgba(128,128,128,0.05)] p-[20px]">
              <div className="flex flex-wrap items-center gap-[6px] text-[14px]">
                <span className="w-[180px] font-bold opacity-85">Firmware Version :</span>
                <span className="font-bold">
                  {appInfo ? `${appInfo.fw_ver} - ${appInfo.arch}` : 'Detecting...'}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-[6px] text-[14px]">
                <span className="w-[180px] font-bold opacity-85">Passwall-SSH Version :</span>
                <span className="font-bold">{appInfo?.version || 'Unknown'}</span>
              </div>
              {updateStatus?.has_update && updateStatus.latest_version && (
                <div className="text-[14px] font-bold" style={{ color: dangerColor }}>
                  Latest Version {updateStatus.latest_version} is available!
                </div>
              )}
              <div className="mt-[5px] flex flex-wrap items-center justify-between gap-[10px]">
                {updateStatus?.has_update ? (
                  <button
                    type="button"
                    disabled
                    className="cursor-not-allowed rounded-[4px] bg-[rgba(128,128,128,0.3)] px-[18px] py-[7px] text-[13px] font-bold text-[#999]"
                  >
                    Click to update
                  </button>
                ) : (
                  <span />
                )}
                <a
                  href="https://github.com/avidemx/Passwall-SSH/releases"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-[6px] rounded-[5px] border border-[#1689d7] bg-[#1689d7] px-[12px] py-[6px] text-[12px] font-semibold text-white transition hover:border-[#0875bd] hover:bg-[#0875bd]"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Check GitHub
                </a>
              </div>
            </div>
          )}

          {/* LOG TAB (#log_box from original main.lua / main.JPG) */}
          {activeTab === 'log' && (
            <div>
              <div className="mb-3 flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={handleClearLog}
                  className="rounded-[3px] border border-[#ff4c4c] bg-transparent px-3 py-1.5 text-xs font-semibold text-[#ff4c4c] transition hover:bg-[#ff4c4c]/10"
                >
                  Clear Logs
                </button>
                <button
                  type="button"
                  onClick={handleCopyLog}
                  className="inline-flex items-center gap-1.5 rounded-[3px] border border-[#1689d7] bg-transparent px-3 py-1.5 text-xs font-semibold text-[#1689d7] transition hover:bg-[#1689d7]/10"
                >
                  {copiedLog ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedLog ? 'Copied!' : 'Copy Logs'}
                </button>
              </div>
              <div className="h-[450px] overflow-y-auto whitespace-pre-wrap rounded-[4px] border border-[rgba(128,128,128,0.4)] bg-transparent p-[10px] font-mono text-[12px]">
                {logs.length === 0 ? (
                  <div className="opacity-60">No log entries.</div>
                ) : (
                  logs.map(renderLogLine)
                )}
                <div ref={logEndRef} />
              </div>
            </div>
          )}
        </main>

        {/* Save & Apply button (.save-apply-wrapper from original main.lua) */}
        <div className="mt-[20px] mb-[10px] flex justify-end">
          <button
            type="button"
            disabled={savingMain}
            onClick={handleSaveApply}
            className="rounded-[3px] border border-[#1689d7] bg-[#1689d7] px-[14px] py-[6px] text-[13px] font-semibold leading-[1.35] text-white transition hover:bg-[#0875bd] disabled:opacity-50"
          >
            {savingMain ? 'Applying...' : 'Save & Apply'}
          </button>
        </div>
      </div>

      {/* Add / Edit Profile Modal */}
      <ProfileModal
        profile={editingProfile}
        isOpen={modalOpen}
        darkMode={isDark}
        onClose={() => setModalOpen(false)}
        onSave={handleSaveProfile}
      />
    </div>
  );
}
