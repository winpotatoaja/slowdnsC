#!/bin/sh
#⚡⚡⚡
TUN_DEV="tun0"
TUN_NET="172.25.0.0/30"
LOG="/tmp/etc/passwall-ssh.log"
NFT_TABLE="tunfw"
ROUTE_TABLE="100"
BYPASS_PREF="11520"
ROUTE_PREF="11530"
CORE_SOCKS_ADDR="127.0.0.1:1080"
HEV_BIN="/usr/bin/hev-socks5-tunnel"
HEV_CONF="/var/run/passwall-ssh-hev.yml"
HEV_LOG="/var/run/passwall-ssh-hev.log"
UDPCUSTOM_IPS_FILE="/var/run/passwall-ssh-udpcustom/server.ips"
UDPCUSTOM_CORE_LOG="/var/run/passwall-ssh-udpcustom/udp-custom.log"
IPV6_FORWARD_BACKUP="/var/run/passwall-ssh-ipv6-forward.bak"
IPV6_RA_BACKUP="/var/run/passwall-ssh-ipv6-ra.bak"
IPV6_BYPASS_STATE="/var/run/passwall-ssh-ipv6-bypass.list"
IPV6_ENABLED=0
if [ -r /proc/sys/net/ipv6/conf/all/disable_ipv6 ]; then
    [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" = "0" ] && IPV6_ENABLED=1
elif [ -s /proc/net/if_inet6 ]; then
    IPV6_ENABLED=1
fi
# Kept at the historical path so init cleanup remains backward-compatible.
TUN_ENGINE_PID="/var/run/passwall-ssh-tun2socks.pid"
# Historical PID path is retained for passwall-ssh init cleanup.
SMARTDNS_PID="/var/run/passwall-ssh-smartdns.pid"
SMARTDNS_CONF="/var/run/passwall-ssh-smartdns.conf"
SMARTDNS_LOG="/var/run/passwall-ssh-smartdns.log"
ROUTE_START_PID="/var/run/passwall-ssh-route-start.pid"
RP_FILTER_BACKUP="/var/run/passwall-ssh-rp_filter.all"
DNSMASQ_HELPER="/usr/share/passwall-ssh/passwall-ssh-dnsmasq.sh"

SELECTED="$(uci -q get passwall-ssh.main.selected_profile 2>/dev/null)"
MODE=""
if [ -n "$SELECTED" ]; then
    MODE="$(uci -q get "passwall-ssh.$SELECTED.type" 2>/dev/null)"
fi
[ -n "$MODE" ] || MODE="$(uci -q get passwall-ssh.main.transport_mode 2>/dev/null)"
[ -n "$MODE" ] || MODE="ssh"

if [ "$MODE" = "udpcustom" ]; then
    DIAL_HOST="$(uci -q get "passwall-ssh.$SELECTED.server" 2>/dev/null)"
    [ -n "$DIAL_HOST" ] || DIAL_HOST="$(awk -F= '/^server=/{print $2; exit}' /var/run/passwall-ssh-udpcustom/udp-custom.conf 2>/dev/null)"
    UDPGW_PORT=""
    DNS_PROTO="TCP"
    DNS_SERVER="8.8.8.8"
else
    SECTION="passwall-ssh.$SELECTED"
    HOST="$(uci -q get "$SECTION.host" 2>/dev/null)"
    PROXY_TYPE="$(uci -q get "$SECTION.proxy_type" 2>/dev/null)"
    PROXY_RAW="$(uci -q get "$SECTION.proxy" 2>/dev/null)"
    UDPGW_PORT="$(uci -q get "$SECTION.udpgw_port" 2>/dev/null)"
    [ -n "$UDPGW_PORT" ] || UDPGW_PORT="7300"

    if [ "$PROXY_TYPE" = "HTTP" ] && [ -n "$PROXY_RAW" ] && [ "$PROXY_RAW" != "none" ] && [ "$PROXY_RAW" != "None" ]; then
        case "$PROXY_RAW" in
            \[*\]:*) DIAL_HOST="${PROXY_RAW#\[}"; DIAL_HOST="${DIAL_HOST%%]*}" ;;
            \[*\]) DIAL_HOST="${PROXY_RAW#\[}"; DIAL_HOST="${DIAL_HOST%\]}" ;;
            *:*:*) DIAL_HOST="$PROXY_RAW" ;;
            *:*) DIAL_HOST="${PROXY_RAW%%:*}" ;;
            *) DIAL_HOST="$PROXY_RAW" ;;
        esac
    else
        DIAL_HOST="$HOST"
    fi

    DNS_PROTO="$(uci -q get passwall-ssh.main.dns_proto 2>/dev/null)"
    [ -n "$DNS_PROTO" ] || DNS_PROTO="UDP"
    case "$DNS_PROTO" in
        DoH|DoH3)
            DNS_SERVER="$(uci -q get passwall-ssh.main.dns_url 2>/dev/null)"
            ;;
        *)
            DNS_SERVER="$(uci -q get passwall-ssh.main.dns_ip 2>/dev/null)"
            ;;
    esac
    if [ "$DNS_SERVER" = "manual" ]; then
        DNS_SERVER="$(uci -q get passwall-ssh.main.dns_manual 2>/dev/null)"
    fi
    [ -n "$DNS_SERVER" ] || DNS_SERVER="1.1.1.1"
fi

log() {
    echo "<span color=\"#3C86AB\">[$(date '+%Y-%m-%d %H:%M:%S')] $*</span>" >> "$LOG"
}

fatal() {
    log "FATAL: $1"
    if [ ! -f /tmp/etc/passwall-ssh.need_restart ]; then
        printf '%s\n' "$1" > /tmp/etc/passwall-ssh.need_restart
    fi
    log "Failure handed to watchdog for recovery."
    return 1
}

ipv4_ok() {
    printf '%s\n' "$1" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
}

ipv6_ok() {
    case "$1" in
        *:*) printf '%s\n' "$1" | grep -qE '^[0-9A-Fa-f:]+$' ;;
        *) return 1 ;;
    esac
}

resolve_family() {
    _host="$1"
    _family="$2"
    _resolved=""

    if [ "$_family" = "4" ] && ipv4_ok "$_host"; then
        printf '%s\n' "$_host"
        return 0
    fi
    if [ "$_family" = "6" ] && ipv6_ok "$_host"; then
        printf '%s\n' "$_host"
        return 0
    fi

    if command -v resolveip >/dev/null 2>&1; then
        if [ "$_family" = "4" ]; then
            _resolved=$(resolveip -4 -t 5 "$_host" 2>/dev/null |
                grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | awk '!seen[$0]++' || true)
        else
            _resolved=$(resolveip -6 -t 5 "$_host" 2>/dev/null |
                grep -E '^[0-9A-Fa-f:]+:[0-9A-Fa-f:]+$' | awk '!seen[$0]++' || true)
        fi
    fi

    if [ -z "$_resolved" ] && command -v nslookup >/dev/null 2>&1; then
        if [ "$_family" = "4" ]; then
            _resolved=$(nslookup "$_host" 2>/dev/null |
                awk '$1 == "Address" { print $NF }' |
                grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | awk '!seen[$0]++' || true)
        else
            _resolved=$(nslookup "$_host" 2>/dev/null |
                awk '$1 == "Address" { print $NF }' |
                grep -E '^[0-9A-Fa-f:]+:[0-9A-Fa-f:]+$' | awk '!seen[$0]++' || true)
        fi
    fi

    printf '%s\n' "$_resolved"
}

cleanup_ipv6_rules() {
    if [ "$IPV6_ENABLED" = "1" ]; then
        if [ -f "$IPV6_BYPASS_STATE" ]; then
            while IFS= read -r _ip || [ -n "$_ip" ]; do
                ipv6_ok "$_ip" || continue
                ip -6 rule del pref "$BYPASS_PREF" to "$_ip/128" table main 2>/dev/null || true
                ip -6 route del "$_ip/128" table "$ROUTE_TABLE" 2>/dev/null || true
            done < "$IPV6_BYPASS_STATE"
        fi
        ip -6 rule del pref "$ROUTE_PREF" fwmark 1 table "$ROUTE_TABLE" 2>/dev/null || true
    fi
    rm -f "$IPV6_BYPASS_STATE"
}

port_listening() {
    { netstat -ln 2>/dev/null; ss -ln 2>/dev/null; } |
        grep -qE '[:.]5335([[:space:]]|$)'
}

pid_is_running() {
    local PID="$1"
    local PID_STATE
    case "$PID" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ -r "/proc/$PID/stat" ] || return 1
    PID_STATE="$(awk '{print $3}' "/proc/$PID/stat" 2>/dev/null)"
    [ -n "$PID_STATE" ] && [ "$PID_STATE" != "Z" ] && [ "$PID_STATE" != "X" ]
}

relax_rp_filter() {
    if [ ! -f "$RP_FILTER_BACKUP" ] && [ -r /proc/sys/net/ipv4/conf/all/rp_filter ]; then
        cat /proc/sys/net/ipv4/conf/all/rp_filter > "$RP_FILTER_BACKUP" 2>/dev/null
    fi
    sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1
    sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1
    sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1
    sysctl -w "net.ipv4.conf.$TUN_DEV.rp_filter=0" >/dev/null 2>&1
    [ -n "$LAN_IF" ] && sysctl -w "net.ipv4.conf.$LAN_IF.rp_filter=0" >/dev/null 2>&1
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1
    if [ "$IPV6_ENABLED" = "1" ]; then
        if [ ! -f "$IPV6_FORWARD_BACKUP" ]; then
            cat /proc/sys/net/ipv6/conf/all/forwarding > "$IPV6_FORWARD_BACKUP" 2>/dev/null || true
        fi
        sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1

        # Enabling forwarding changes Linux RA behaviour: accept_ra=1 stops
        # accepting Router Advertisements. Preserve auto-RA only on the
        # selected upstream interface, and restore it when the tunnel stops.
        if [ -n "$WAN_IF6" ] && [ -r "/proc/sys/net/ipv6/conf/$WAN_IF6/accept_ra" ]; then
            _ra_value=$(cat "/proc/sys/net/ipv6/conf/$WAN_IF6/accept_ra" 2>/dev/null)
            if [ "$_ra_value" = "1" ]; then
                printf '%s|1\n' "$WAN_IF6" > "$IPV6_RA_BACKUP" || return 1
                sysctl -w "net.ipv6.conf.$WAN_IF6.accept_ra=2" >/dev/null 2>&1 || return 1
            fi
        fi
    fi
}

restore_rp_filter() {
    if [ -f "$RP_FILTER_BACKUP" ]; then
        _old=$(cat "$RP_FILTER_BACKUP" 2>/dev/null)
        case "$_old" in
            0|1|2) sysctl -w net.ipv4.conf.all.rp_filter="$_old" >/dev/null 2>&1 ;;
        esac
        rm -f "$RP_FILTER_BACKUP"
    fi
    if [ -f "$IPV6_RA_BACKUP" ]; then
        _ra_if=""
        _ra_old=""
        IFS='|' read -r _ra_if _ra_old < "$IPV6_RA_BACKUP"
        case "$_ra_if" in
            ""|*[!A-Za-z0-9_.-]*) ;;
            *)
                case "$_ra_old" in
                    0|1|2) sysctl -w "net.ipv6.conf.$_ra_if.accept_ra=$_ra_old" >/dev/null 2>&1 ;;
                esac
                ;;
        esac
        rm -f "$IPV6_RA_BACKUP"
    fi
    if [ -f "$IPV6_FORWARD_BACKUP" ]; then
        _old=$(cat "$IPV6_FORWARD_BACKUP" 2>/dev/null)
        case "$_old" in
            0|1) sysctl -w net.ipv6.conf.all.forwarding="$_old" >/dev/null 2>&1 ;;
        esac
        rm -f "$IPV6_FORWARD_BACKUP"
    fi
}

resolve_server() {
    if [ -z "$DIAL_HOST" ]; then
        if [ "$MODE" = "udpcustom" ]; then
            fatal "UDP Custom server is unavailable."
        else
            fatal "SSH host / HTTP proxy is unavailable."
        fi
        return 1
    fi

    case "$DIAL_HOST" in
        \[*\]) DIAL_HOST="${DIAL_HOST#\[}"; DIAL_HOST="${DIAL_HOST%\]}" ;;
    esac

    DNS_IPS4=""
    DNS_IPS6=""
    if ipv4_ok "$DIAL_HOST"; then
        DNS_IPS4="$DIAL_HOST"
    elif ipv6_ok "$DIAL_HOST"; then
        DNS_IPS6="$DIAL_HOST"
    else
        if [ "$MODE" = "udpcustom" ] && [ -s "$UDPCUSTOM_IPS_FILE" ]; then
            DNS_IPS4=$(grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "$UDPCUSTOM_IPS_FILE" | awk '!seen[$0]++')
        else
            DNS_IPS4=$(resolve_family "$DIAL_HOST" 4)
        fi
        [ "$IPV6_ENABLED" = "1" ] && DNS_IPS6=$(resolve_family "$DIAL_HOST" 6)
    fi

    if [ "$MODE" = "udpcustom" ]; then
        ACTIVE_RAW=$({ ss -H -un 2>/dev/null | awk 'NF >= 5 { print $5 }'; netstat -un 2>/dev/null | awk 'NF >= 5 { print $5 }'; } |
            sed -E 's/^\[([^]]+)\]:[0-9]+$/\1/; s/^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):[0-9]+$/\1/; s/:([0-9]+)$//' || true)
    else
        ACTIVE_RAW=$({ ss -H -tn state established 2>/dev/null | awk 'NF >= 5 { print $5 }'; netstat -tn 2>/dev/null | awk 'tolower($6) == "established" { print $5 }'; } |
            sed -E 's/^\[([^]]+)\]:[0-9]+$/\1/; s/^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):[0-9]+$/\1/; s/:([0-9]+)$//' || true)
    fi

    ACTIVE_IPS4=$(printf '%s\n' "$ACTIVE_RAW" |
        grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' |
        grep -vE '^(127\.|192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)' |
        awk '!seen[$0]++' || true)
    ACTIVE_IPS6=""
    if [ "$IPV6_ENABLED" = "1" ]; then
        ACTIVE_IPS6=$(printf '%s\n' "$ACTIVE_RAW" |
            grep -E '^[0-9A-Fa-f:]+:[0-9A-Fa-f:]+$' |
            grep -viE '^(::1|fe80:|fc|fd|ff)' |
            awk '!seen[$0]++' || true)
    fi

    ALL_BYPASS_IPS4=$(printf '%s\n%s\n' "$DNS_IPS4" "$ACTIVE_IPS4" |
        grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | awk '!seen[$0]++')
    ALL_BYPASS_IPS6=$(printf '%s\n%s\n' "$DNS_IPS6" "$ACTIVE_IPS6" |
        grep -E '^[0-9A-Fa-f:]+:[0-9A-Fa-f:]+$' | awk '!seen[$0]++')

    if [ -z "$ALL_BYPASS_IPS4" ] && [ -z "$ALL_BYPASS_IPS6" ]; then
        fatal "No bypass IPs were detected for endpoint $DIAL_HOST."
        return 1
    fi

    if [ "$MODE" != "udpcustom" ] && ! ipv4_ok "$DIAL_HOST" && ! ipv6_ok "$DIAL_HOST"; then
        TMP_HOSTS=$(mktemp)
        cp /etc/hosts "$TMP_HOSTS" 2>/dev/null || : > "$TMP_HOSTS"
        sed -i '/#PASSWALLSSH/d' "$TMP_HOSTS" 2>/dev/null
        for _ip in $ALL_BYPASS_IPS4 $ALL_BYPASS_IPS6; do
            printf '%s %s #PASSWALLSSH\n' "$_ip" "$DIAL_HOST" >> "$TMP_HOSTS"
        done
        cat "$TMP_HOSTS" > /etc/hosts
        rm -f "$TMP_HOSTS"
    fi

    NFT_IP_LIST4=$(printf '%s\n' "$ALL_BYPASS_IPS4" | tr '\n' ',' | sed 's/,$//')
    NFT_IP_LIST6=$(printf '%s\n' "$ALL_BYPASS_IPS6" | tr '\n' ',' | sed 's/,$//')
    return 0
}

write_hev_config() {
    local TMP_CONF="${HEV_CONF}.tmp.$$"

    mkdir -p /var/run || {
        fatal "Failed to create the HEV runtime directory."
        return 1
    }

    {
        printf '%s\n' \
            'tunnel:' \
            '  name: tun0' \
            '  mtu: 1500' \
            '  multi-queue: false' \
            '  ipv4: 172.25.0.1' \
            "  icmp: 'off'"
        if [ "$IPV6_ENABLED" = "1" ]; then
            printf '%s\n' "  ipv6: 'fc00::1'"
        fi
        printf '%s\n' \
            'socks5:' \
            '  address: 127.0.0.1' \
            '  port: 1080' \
            "  udp: 'udp'" \
            'misc:' \
            '  log-file: stderr' \
            '  log-level: warn' \
            '  limit-nofile: 65535'
    } > "$TMP_CONF" || {
        rm -f "$TMP_CONF"
        fatal "Failed to write HEV configuration."
        return 1
    }

    chmod 600 "$TMP_CONF"
    mv -f "$TMP_CONF" "$HEV_CONF" || {
        rm -f "$TMP_CONF"
        fatal "Failed to install HEV configuration."
        return 1
    }
    return 0
}

start_hev() {
    local _wait=0
    local _pid=""

    rm -f "$TUN_ENGINE_PID"

    [ -x "$HEV_BIN" ] || {
        fatal "HEV runtime not found at $HEV_BIN. Install the official hev-socks5-tunnel package."
        return 1
    }

    write_hev_config || return 1

    # Discard only a stale tun0 left by an earlier Passwall-SSH start.
    # HEV creates and configures tun0 itself.
    if ip link show "$TUN_DEV" >/dev/null 2>&1; then
        ip link del "$TUN_DEV" >/dev/null 2>&1 || {
            fatal "Failed to remove stale $TUN_DEV before starting HEV."
            return 1
        }
    fi

    : > "$HEV_LOG"
    "$HEV_BIN" "$HEV_CONF" >> "$HEV_LOG" 2>&1 </dev/null &
    _pid=$!
    printf '%s\n' "$_pid" > "$TUN_ENGINE_PID"

    while [ "$_wait" -lt 10 ]; do
        _pid=$(cat "$TUN_ENGINE_PID" 2>/dev/null)
        if [ -z "$_pid" ] || ! pid_is_running "$_pid"; then
            [ -s "$HEV_LOG" ] && tail -n 12 "$HEV_LOG" >> "$LOG"
            fatal "HEV exited or failed to create its TUN interface."
            return 1
        fi

        if ip link show "$TUN_DEV" 2>/dev/null | grep -q "UP"; then
            relax_rp_filter
            return 0
        fi

        sleep 1
        _wait=$((_wait + 1))
    done

    [ -s "$HEV_LOG" ] && tail -n 12 "$HEV_LOG" >> "$LOG"
    fatal "HEV did not bring $TUN_DEV UP within 10 seconds."
    return 1
}

start_tun_engine() {
    # Both backends expose SOCKS5 UDP ASSOCIATE on 127.0.0.1:1080:
    # - SSH-Core transports UDP through its integrated shared-channel UDPGW bridge.
    # - UDP Custom transports UDP directly through its QUIC SOCKS5 implementation.
    # HEV is the shared TUN frontend for both profile types.
    start_hev
}
setup_nft() {
    nft delete table inet "$NFT_TABLE" 2>/dev/null

    local RULES="add table inet $NFT_TABLE
    add chain inet $NFT_TABLE prerouting { type filter hook prerouting priority mangle; policy accept; }
    add chain inet $NFT_TABLE output { type route hook output priority mangle; policy accept; }"

    if [ "$MODE" = "udpcustom" ]; then
        # DNS requests addressed to the router must reach dnsmasq before marking.
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 udp dport 53 accept
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 tcp dport 53 accept"
        if [ "$IPV6_ENABLED" = "1" ]; then
            RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv6 udp dport 53 accept
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv6 tcp dport 53 accept"
        fi
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta l4proto udp udp dport { 443, 853 } drop"
    fi

    RULES="$RULES
    add rule inet $NFT_TABLE prerouting ip daddr 127.0.0.0/8 accept
    add rule inet $NFT_TABLE prerouting ip daddr $TUN_NET accept
    add rule inet $NFT_TABLE prerouting ip daddr 169.254.0.0/16 accept
    add rule inet $NFT_TABLE prerouting ip daddr 224.0.0.0/4 accept
    add rule inet $NFT_TABLE prerouting ip daddr 255.255.255.255 accept
    add rule inet $NFT_TABLE output ip daddr 127.0.0.0/8 accept
    add rule inet $NFT_TABLE output ip daddr $TUN_NET accept
    add rule inet $NFT_TABLE output ip daddr 169.254.0.0/16 accept
    add rule inet $NFT_TABLE output ip daddr 224.0.0.0/4 accept
    add rule inet $NFT_TABLE output ip daddr 255.255.255.255 accept"

    if [ "$IPV6_ENABLED" = "1" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting ip6 daddr ::1/128 accept
        add rule inet $NFT_TABLE prerouting ip6 daddr fe80::/10 accept
        add rule inet $NFT_TABLE prerouting ip6 daddr fc00::/7 accept
        add rule inet $NFT_TABLE prerouting ip6 daddr ff00::/8 accept
        add rule inet $NFT_TABLE output ip6 daddr ::1/128 accept
        add rule inet $NFT_TABLE output ip6 daddr fe80::/10 accept
        add rule inet $NFT_TABLE output ip6 daddr fc00::/7 accept
        add rule inet $NFT_TABLE output ip6 daddr ff00::/8 accept"
    fi

    if [ -n "$LAN_SUBNET" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip daddr $LAN_SUBNET accept
        add rule inet $NFT_TABLE output ip daddr $LAN_SUBNET accept"
    fi
    if [ "$IPV6_ENABLED" = "1" ] && [ -n "$LAN_SUBNET6" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip6 daddr $LAN_SUBNET6 accept
        add rule inet $NFT_TABLE output ip6 daddr $LAN_SUBNET6 accept"
    fi

    if [ -n "$WAN_SUBNET" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip daddr $WAN_SUBNET accept
        add rule inet $NFT_TABLE output ip daddr $WAN_SUBNET accept"
    fi
    if [ "$IPV6_ENABLED" = "1" ] && [ -n "$WAN_SUBNET6" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip6 daddr $WAN_SUBNET6 accept
        add rule inet $NFT_TABLE output ip6 daddr $WAN_SUBNET6 accept"
    fi

    if [ -n "$WAN_GW" ] && ipv4_ok "$WAN_GW"; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip daddr $WAN_GW accept
        add rule inet $NFT_TABLE output ip daddr $WAN_GW accept"
    fi
    if [ "$IPV6_ENABLED" = "1" ] && [ -n "$WAN_GW6" ] && ipv6_ok "$WAN_GW6"; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip6 daddr $WAN_GW6 accept
        add rule inet $NFT_TABLE output ip6 daddr $WAN_GW6 accept"
    fi

    if [ -n "$NFT_IP_LIST4" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip daddr { $NFT_IP_LIST4 } accept
        add rule inet $NFT_TABLE output ip daddr { $NFT_IP_LIST4 } accept"
    fi
    if [ "$IPV6_ENABLED" = "1" ] && [ -n "$NFT_IP_LIST6" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip6 daddr { $NFT_IP_LIST6 } accept
        add rule inet $NFT_TABLE output ip6 daddr { $NFT_IP_LIST6 } accept"
    fi

    # TCP and UDP from both address families use the same policy mark.
    RULES="$RULES
    add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta l4proto { tcp, udp } meta mark set 1
    add rule inet $NFT_TABLE output meta l4proto { tcp, udp } meta mark set 1"

    echo "$RULES" | nft -f - || { fatal "Failed to apply nftables rules"; return 1; }

    nft add chain inet fw4 passwall_fwd 2>/dev/null
    nft flush chain inet fw4 passwall_fwd 2>/dev/null

    nft add rule inet fw4 passwall_fwd oifname "$TUN_DEV" tcp flags syn tcp option maxseg size set rt mtu 2>/dev/null
    nft add rule inet fw4 passwall_fwd iifname "$LAN_IF" oifname "$TUN_DEV" accept 2>/dev/null
    nft add rule inet fw4 passwall_fwd iifname "$TUN_DEV" oifname "$LAN_IF" accept 2>/dev/null
    nft add rule inet fw4 passwall_fwd iifname "$TUN_DEV" ct state established,related accept 2>/dev/null
    if ! nft -a list chain inet fw4 forward 2>/dev/null | grep -q "jump passwall_fwd"; then
        nft insert rule inet fw4 forward jump passwall_fwd 2>/dev/null
    fi

    if ! nft -a list chain inet fw4 srcnat 2>/dev/null | grep -q "oifname \"$TUN_DEV\" masquerade"; then
        nft add rule inet fw4 srcnat oifname "$TUN_DEV" masquerade 2>/dev/null
    fi
}

setup_route() {
    if ! ip link show "$TUN_DEV" 2>/dev/null | grep -q "UP"; then
        fatal "Interface $TUN_DEV is not UP before installing routes!"
        return 1
    fi

    while ip -4 rule del pref "$BYPASS_PREF" 2>/dev/null; do :; done
    while ip -4 rule del pref "$ROUTE_PREF" 2>/dev/null; do :; done
    while ip -4 rule del fwmark 1 table "$ROUTE_TABLE" 2>/dev/null; do :; done

    cleanup_ipv6_rules

    if [ -n "$LAN_SUBNET" ]; then
        ip -4 route replace "$LAN_SUBNET" dev "$LAN_IF" table "$ROUTE_TABLE" 2>/dev/null
    fi
    if [ "$IPV6_ENABLED" = "1" ] && [ -n "$LAN_SUBNET6" ]; then
        ip -6 route replace "$LAN_SUBNET6" dev "$LAN_IF" table "$ROUTE_TABLE" 2>/dev/null
    fi

    if [ -n "$WAN_IF" ]; then
        for _ip in $ALL_BYPASS_IPS4; do
            ip -4 rule add pref "$BYPASS_PREF" to "$_ip/32" table main 2>/dev/null || true
            if [ -n "$WAN_GW" ] && ipv4_ok "$WAN_GW"; then
                ip -4 route replace "$_ip/32" via "$WAN_GW" dev "$WAN_IF" table "$ROUTE_TABLE" 2>/dev/null
            else
                ip -4 route replace "$_ip/32" dev "$WAN_IF" table "$ROUTE_TABLE" 2>/dev/null
            fi
        done
    fi

    if [ "$IPV6_ENABLED" = "1" ] && [ -n "$WAN_IF6" ]; then
        : > "$IPV6_BYPASS_STATE" || {
            fatal "Failed to create IPv6 endpoint-bypass state."
            return 1
        }
        for _ip in $ALL_BYPASS_IPS6; do
            printf '%s\n' "$_ip" >> "$IPV6_BYPASS_STATE" || {
                fatal "Failed to record IPv6 endpoint bypass rule for $_ip."
                return 1
            }
            ip -6 rule add pref "$BYPASS_PREF" to "$_ip/128" table main || {
                fatal "Failed to add IPv6 endpoint bypass rule for $_ip."
                return 1
            }
            if [ -n "$WAN_GW6" ] && ipv6_ok "$WAN_GW6"; then
                ip -6 route replace "$_ip/128" via "$WAN_GW6" dev "$WAN_IF6" table "$ROUTE_TABLE" 2>/dev/null
            else
                ip -6 route replace "$_ip/128" dev "$WAN_IF6" table "$ROUTE_TABLE" 2>/dev/null
            fi
        done
    fi

    ip -4 route replace default dev "$TUN_DEV" table "$ROUTE_TABLE" || {
        fatal "Failed to install IPv4 default route in table $ROUTE_TABLE!"
        return 1
    }
    ip -4 rule add pref "$ROUTE_PREF" fwmark 1 table "$ROUTE_TABLE" || {
        fatal "Failed to install IPv4 fwmark rule for table $ROUTE_TABLE!"
        return 1
    }

    if [ "$IPV6_ENABLED" = "1" ]; then
        ip -6 route replace default dev "$TUN_DEV" table "$ROUTE_TABLE" || {
            fatal "Failed to install IPv6 default route in table $ROUTE_TABLE!"
            return 1
        }
        ip -6 rule add pref "$ROUTE_PREF" fwmark 1 table "$ROUTE_TABLE" || {
            fatal "Failed to install IPv6 fwmark rule for table $ROUTE_TABLE!"
            return 1
        }
    fi

    ip -4 route flush cache 2>/dev/null
    [ "$IPV6_ENABLED" != "1" ] || ip -6 route flush cache 2>/dev/null
}

backup_and_set_dnsmasq() {
    [ -x "$DNSMASQ_HELPER" ] || {
        fatal "Persistent dnsmasq helper is missing: $DNSMASQ_HELPER"
        return 1
    }
    "$DNSMASQ_HELPER" apply 5335 "$MODE" || {
        fatal "Failed to configure dnsmasq to use SmartDNS."
        return 1
    }
    sleep 1
}

restore_dnsmasq() {
    if [ -x "$DNSMASQ_HELPER" ]; then
        if ! "$DNSMASQ_HELPER" restore >/dev/null 2>&1; then
            log "WARNING: dnsmasq settings could not be restored; persistent backup was retained."
        fi
    fi
}

find_smartdns_binary() {
    for _candidate in /usr/sbin/smartdns /usr/bin/smartdns /usr/local/sbin/smartdns /tmp/smartdns; do
        if [ -x "$_candidate" ]; then
            SMARTDNS_BIN="$_candidate"
            return 0
        fi
    done
    return 1
}

write_smartdns_config() {
    local PROTO="$1"
    local SERVER="$2"
    local UPSTREAM_LINE=""
    local UPSTREAM_URL=""
    local NEED_BOOTSTRAP=0
    local TMP_CONF="${SMARTDNS_CONF}.tmp.$$"

    [ -n "$SERVER" ] || {
        fatal "DNS upstream server is empty."
        return 1
    }

    # Keep the generated config limited to a hostname/IP and URL characters.
    if ! printf '%s\n' "$SERVER" | grep -qE '^[A-Za-z0-9._:/?=&%+-]+$'; then
        fatal "DNS upstream contains unsupported characters."
        return 1
    fi

    case "$PROTO" in
        UDP) UPSTREAM_LINE="server $SERVER" ;;
        TCP) UPSTREAM_LINE="server-tcp $SERVER" ;;
        DoT) UPSTREAM_LINE="server-tls $SERVER" ;;
        DoH)
            case "$SERVER" in
                https://*) UPSTREAM_URL="$SERVER" ;;
                http://*)
                    fatal "DoH upstream must use HTTPS."
                    return 1
                    ;;
                *) UPSTREAM_URL="https://$SERVER" ;;
            esac
            UPSTREAM_LINE="server-https $UPSTREAM_URL"
            ;;
        DoQ) UPSTREAM_LINE="server-quic $SERVER" ;;
        DoH3)
            case "$SERVER" in
                h3://*) UPSTREAM_URL="$SERVER" ;;
                https://*) UPSTREAM_URL="h3://${SERVER#https://}" ;;
                http://*)
                    fatal "DoH3 upstream must use HTTPS/HTTP3."
                    return 1
                    ;;
                *) UPSTREAM_URL="h3://$SERVER" ;;
            esac
            UPSTREAM_LINE="server-h3 $UPSTREAM_URL"
            ;;
        *)
            fatal "Unsupported DNS protocol: $PROTO"
            return 1
            ;;
    esac

    # A hostname-based upstream needs IP-based bootstrap resolvers.
    case "$SERVER" in
        *[!0-9.:/]*)
            NEED_BOOTSTRAP=1
            ;;
    esac

    mkdir -p /var/run
    {
        printf '%s\n' \
            'bind 127.0.0.1:5335' \
            'bind-tcp 127.0.0.1:5335' \
            'cache-size 1024' \
            'cache-persist yes' \
            'dualstack-ip-selection no' \
            'speed-check-mode none' \
            'log-level off' \
            'log-file /dev/null' \
            'log-console no'
        if [ "$NEED_BOOTSTRAP" = "1" ]; then
            printf '%s\n' \
                'server 1.1.1.1 -bootstrap-dns' \
                'server 8.8.8.8 -bootstrap-dns'
        fi
        printf '%s\n' "$UPSTREAM_LINE"
    } > "$TMP_CONF" || {
        rm -f "$TMP_CONF"
        fatal "Failed to write SmartDNS configuration."
        return 1
    }

    chmod 600 "$TMP_CONF"
    mv -f "$TMP_CONF" "$SMARTDNS_CONF" || {
        rm -f "$TMP_CONF"
        fatal "Failed to install SmartDNS configuration."
        return 1
    }
    return 0
}

launch_smartdns_instance() {
    local PROTO="$1"
    local SERVER="$2"
    local OLD_PID=""
    local DNS_WAIT=0
    local DNS_PID=""

    find_smartdns_binary || {
        fatal "SmartDNS binary not found. Install it at /usr/sbin/smartdns or /usr/bin/smartdns (or temporarily /tmp/smartdns)."
        return 1
    }

    write_smartdns_config "$PROTO" "$SERVER" || return 1

    if [ -f "$SMARTDNS_PID" ]; then
        OLD_PID=$(cat "$SMARTDNS_PID" 2>/dev/null)
        case "$OLD_PID" in
            ""|*[!0-9]*) ;;
            *)
                kill "$OLD_PID" 2>/dev/null || true
                sleep 1
                ;;
        esac
        rm -f "$SMARTDNS_PID"
    fi

    : > "$SMARTDNS_LOG"
    "$SMARTDNS_BIN" -f -c "$SMARTDNS_CONF" -p - >> "$SMARTDNS_LOG" 2>&1 &
    echo $! > "$SMARTDNS_PID"

    while [ "$DNS_WAIT" -lt 8 ]; do
        DNS_PID=$(cat "$SMARTDNS_PID" 2>/dev/null)
        if [ -n "$DNS_PID" ] && pid_is_running "$DNS_PID" && port_listening; then
            return 0
        fi
        if [ -n "$DNS_PID" ] && ! pid_is_running "$DNS_PID"; then
            break
        fi
        sleep 1
        DNS_WAIT=$((DNS_WAIT + 1))
    done

    [ -s "$SMARTDNS_LOG" ] && tail -n 12 "$SMARTDNS_LOG" >> "$LOG"
    return 1
}

start_smartdns() {
    if [ "$MODE" != "udpcustom" ]; then
        log "Starting SmartDNS Resolver ($DNS_PROTO -> $DNS_SERVER)"
    fi

    if ! launch_smartdns_instance "$DNS_PROTO" "$DNS_SERVER"; then
        fatal "SmartDNS failed to listen on 127.0.0.1:5335!"
        return 1
    fi

    if ! backup_and_set_dnsmasq; then
        if [ "$MODE" != "udpcustom" ]; then
            stop
        fi
        return 1
    fi

    if [ "$MODE" = "udpcustom" ]; then
        if command -v curl >/dev/null 2>&1; then
            if curl -4 -sI -m 5 https://www.google.com >/dev/null 2>&1; then
                echo "<font color=\"#00FFFF\">[$(date '+%Y-%m-%d %H:%M:%S')] NICE! HTTPS &amp; TCP Tunnel OK</font>" >> "$LOG"
            else
                log "WARNING: HTTPS test failed; check DNS or tun0."
                [ -s "$UDPCUSTOM_CORE_LOG" ] && tail -n 8 "$UDPCUSTOM_CORE_LOG" >> "$LOG" || true
            fi
        fi
        return 0
    else
        log "Checking UDP Support | Port : $UDPGW_PORT"
        if nslookup github.com 1.1.1.1 >/dev/null 2>&1; then
            echo "<font color=\"#00FFFF\">[$(date '+%Y-%m-%d %H:%M:%S')] NICE! Server supports UDP</font>" >> "$LOG"
        else
            echo "<font color=\"#FFFF00\">[$(date '+%Y-%m-%d %H:%M:%S')] WARNING: Server does not support UDP, or check the UDPGW port (default: 7300).</font>" >> "$LOG"
        fi
    fi
}

start() {

    LAN_IF=$(uci -q get network.lan.device)
    [ -z "$LAN_IF" ] && LAN_IF=$(uci -q get network.lan.ifname)
    [ -z "$LAN_IF" ] && LAN_IF="br-lan"
    LAN_SUBNET=$(ip -4 route show dev "$LAN_IF" proto kernel scope link 2>/dev/null |
        awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')
    [ -n "$LAN_SUBNET" ] || LAN_SUBNET=$(ip -4 route show dev "$LAN_IF" 2>/dev/null |
        awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')

    LAN_SUBNET6=""
    if [ "$IPV6_ENABLED" = "1" ]; then
        LAN_SUBNET6=$(ip -6 route show dev "$LAN_IF" proto kernel scope link 2>/dev/null |
            awk '$1 ~ /:/ && $1 != "default" && tolower($1) !~ /^fe80:/ && tolower($1) !~ /^(fc|fd)/ { print $1; exit }')
        [ -n "$LAN_SUBNET6" ] || LAN_SUBNET6=$(ip -6 route show dev "$LAN_IF" 2>/dev/null |
            awk '$1 ~ /:/ && $1 != "default" && tolower($1) !~ /^fe80:/ && tolower($1) !~ /^(fc|fd)/ { print $1; exit }')
    fi

    _def=$(ip -4 route show default 2>/dev/null | awk '$0 !~ /dev tun0/ { print; exit }')
    WAN_GW=$(printf '%s\n' "$_def" | awk '{
        for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit }
    }')
    WAN_IF=$(printf '%s\n' "$_def" | awk '{
        for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }
    }')
    WAN_SUBNET=""
    if [ -n "$WAN_IF" ]; then
        WAN_SUBNET=$(ip -4 route show dev "$WAN_IF" proto kernel scope link 2>/dev/null |
            awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')
    fi

    _def6=""
    WAN_GW6=""
    WAN_IF6=""
    WAN_SUBNET6=""
    if [ "$IPV6_ENABLED" = "1" ]; then
        _def6=$(ip -6 route show default 2>/dev/null | awk '$0 !~ /dev tun0/ { print; exit }')
        WAN_GW6=$(printf '%s\n' "$_def6" | awk '{
            for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit }
        }')
        WAN_IF6=$(printf '%s\n' "$_def6" | awk '{
            for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }
        }')
        if [ -n "$WAN_IF6" ]; then
            WAN_SUBNET6=$(ip -6 route show dev "$WAN_IF6" proto kernel scope link 2>/dev/null |
                awk '$1 ~ /:/ && $1 != "default" && tolower($1) !~ /^fe80:/ && tolower($1) !~ /^(fc|fd)/ { print $1; exit }')
        fi
    fi

    resolve_server || return 1
    # UDP Custom logs this stage in its supervisor; avoid a duplicate entry.
    if [ "$MODE" != "udpcustom" ]; then
        log "Preparing VPN routes"
    fi
    start_tun_engine || return 1
    setup_nft || return 1
    setup_route || return 1
    start_smartdns || return 1
    echo "<font color=\"#00FF00\">[$(date '+%Y-%m-%d %H:%M:%S')] Service Started</font>" >> "$LOG"
    echo "CONNECTED" > /tmp/etc/passwall-ssh.state
}

stop() {
    log "Stopping service and cleaning rules..."

    for PID_FILE in "$TUN_ENGINE_PID"; do
        if [ -f "$PID_FILE" ]; then
            PID=$(cat "$PID_FILE" 2>/dev/null)
            if [ -n "$PID" ]; then
                kill "$PID" 2>/dev/null
                sleep 1
                kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null
            fi
            rm -f "$PID_FILE"
        fi
    done
    rm -f "$HEV_CONF" "$HEV_LOG"

    ip link del "$TUN_DEV" 2>/dev/null
    # Remove leftovers from the earlier two-TUN experiment.
    ip link del tun1 2>/dev/null
    ip -4 route flush table "$ROUTE_TABLE" 2>/dev/null
    ip -4 route flush table 101 2>/dev/null
    if [ "$IPV6_ENABLED" = "1" ]; then
        ip -6 route flush table "$ROUTE_TABLE" 2>/dev/null
        ip -6 route flush table 101 2>/dev/null
    fi

    while ip -4 rule del pref "$BYPASS_PREF" 2>/dev/null; do :; done
    while ip -4 rule del pref "$ROUTE_PREF" 2>/dev/null; do :; done
    while ip -4 rule del pref 11531 2>/dev/null; do :; done
    while ip -4 rule del fwmark 1 table "$ROUTE_TABLE" 2>/dev/null; do :; done
    while ip -4 rule del fwmark 2 table 101 2>/dev/null; do :; done
    cleanup_ipv6_rules
    if [ "$IPV6_ENABLED" = "1" ]; then
        while ip -6 rule del fwmark 2 table 101 2>/dev/null; do :; done
    fi

    nft delete table inet "$NFT_TABLE" 2>/dev/null

    while true; do
        handle=$(nft -a list chain inet fw4 forward 2>/dev/null | grep "jump passwall_fwd" | awk '{print $NF; exit}')
        [ -n "$handle" ] || break
        nft delete rule inet fw4 forward handle "$handle" 2>/dev/null || break
    done
    nft flush chain inet fw4 passwall_fwd 2>/dev/null
    nft delete chain inet fw4 passwall_fwd 2>/dev/null

    while true; do
        handle_nat=$(nft -a list chain inet fw4 srcnat 2>/dev/null | grep "oifname \"$TUN_DEV\" masquerade" | awk '{print $NF; exit}')
        [ -n "$handle_nat" ] || break
        nft delete rule inet fw4 srcnat handle "$handle_nat" 2>/dev/null || break
    done


    restore_rp_filter

    TMP_HOSTS=$(mktemp)
    cp /etc/hosts "$TMP_HOSTS" 2>/dev/null || : > "$TMP_HOSTS"
    sed -i '/#PASSWALLSSH/d' "$TMP_HOSTS" 2>/dev/null
    cat "$TMP_HOSTS" > /etc/hosts
    rm -f "$TMP_HOSTS"

    if [ -f "$SMARTDNS_PID" ]; then
        PID=$(cat "$SMARTDNS_PID" 2>/dev/null)
        if [ -n "$PID" ]; then
            kill "$PID" 2>/dev/null
            sleep 1
            kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null
        fi
        rm -f "$SMARTDNS_PID"
    fi

    restore_dnsmasq
    rm -f "$SMARTDNS_CONF"
    log "SmartDNS Stopped - DNS Restored"
    echo "<font color=\"#FFA500\">[$(date '+%Y-%m-%d %H:%M:%S')] Service Stopped</font>" >> "$LOG"
}

case "$1" in
start)
    echo "$$" > "$ROUTE_START_PID"
    trap 'rm -f "$ROUTE_START_PID"' 0
    trap 'exit 143' TERM INT HUP
    start
;;
stop)
    stop
;;
*)
    echo "Usage: $0 {start|stop}"
;;
esac
