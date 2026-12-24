# Engine B DNS Delegation Finding — 2026-12-23

## Key finding

The previous direct-authority probe targeted the wrong DNS servers. It treated the Cloudflare nameservers for the parent zone as the SlowDNS endpoint because an NS lookup through `dig +short NS ns-sgt.vipreem.my.id` returned no answer-section NS records. That interpretation was incomplete: the actual delegation was present in the DNS referral's Authority section, with glue in Additional.

The DNS captures from run #51349067962 show this referral consistently:

- Query suffix: `ns-sgt.vipreem.my.id`
- Authority owner: `ns-sgt.vipreem.my.id`
- Authority RR: `NS sgt.vipreem.my.id`
- Additional glue: `sgt.vipreem.my.id A 129.226.95.101`
- Response header: `0x8100` (QR=1, AA=0, RA=0, RCODE=NOERROR)
- Counts: `QD=1, AN=0, NS=1, AR=2`

The NS answer is not in the Answer section. It is a referral. The earlier report's `DNS_NO_ANSWER` classification therefore described the absence of Answer RRs on the Cloudflare referral, not a DNS application-level response from the SlowDNS endpoint.

## Correct next target

The delegated nameserver is `sgt.vipreem.my.id`, with captured glue IPv4 `129.226.95.101`. Keep the DNS name suffix unchanged as `ns-sgt.vipreem.my.id`; direct the DNS transport to the delegated nameserver IP.

## Direct delegated-server test

A guarded workflow was added and automatically triggered:

- Workflow run: [#51352501575](https://github.com/winpotatoaja/superlite_core/actions/runs/51352501575)
- Workflow: `.github/workflows/engineb-live-delegated-ns-probe.yml`
- It first rechecks the Authority referral and Additional glue and only proceeds if the NS and IP exactly match the captured values.
- It then compares flat versus split Noise stream writes across all 14 QTYPEs against `129.226.95.101:53`.
- Noise NK is tested; no IK claim is made.

## Interpretation of the previous direct-authority run

Run #51349067962 did not reach the SlowDNS server. Its 756 DNS responses were Cloudflare referrals (NOERROR, no Answer, one Authority NS, glue in Additional). They cannot be interpreted as failed XQ handshakes or evidence that the server rejected the Noise messages.

## Scope

This correction and probe are research-only on `research/slowdns-carrier-analysis`. No production SlowDNS code, package, build/release workflow, or `main` branch was changed.
