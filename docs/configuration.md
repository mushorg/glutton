# Configuration

Glutton uses Viper. It reads two files from `--confpath`: `config/config.yaml` (main settings) and `config/rules.yaml` (TCP/UDP traffic rounting rules). If either is missing, Glutton falls back to embedded defaults.

For the exact defaults shipped with the binary, see `[config/config.yaml](../config/config.yaml)` and `[config/rules.yaml](../config/rules.yaml)`.

## CLI flags

CLI flags override the matching keys in `config.yaml`.


| Flag          | Short | Default            | Notes                                                                        |
| ------------- | ----- | ------------------ | ---------------------------------------------------------------------------- |
| `--interface` | `-i`  | `eth0`             | Bound as `interface`.                                                        |
| `--ssh`       | `-s`  | `2222`             | Overrides `ports.ssh`. Match this to the port your sshd actually listens on. |
| `--logpath`   | `-l`  | `/dev/null`        | Rotating JSON log file path. Logs also go to stdout. `/dev/null`, an empty path, or any non-regular file (device, pipe) means stdout only. |
| `--confpath`  | `-c`  | `config/`          | Directory holding `config.yaml` and `rules.yaml`.                            |
| `--debug`     | `-d`  | `false`            | Parsed and bound, but not yet wired into `slog.HandlerOptions`.              |
| `--version`   | —     | `false`            | Prints version and exits before runtime init.                                |
| `--var-dir`   | —     | `/var/lib/glutton` | Directory for `glutton.id`.                                                  |


## Main config

Source: `config/config.yaml`. Keys you'll most often touch:


| Key                                                                  | Default                  | Description                                                                                                                                                                         |
| -------------------------------------------------------------------- | ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ports.tcp`                                                          | `5000`                   | Local TCP TPROXY listener port.                                                                                                                                                     |
| `ports.udp`                                                          | `5001`                   | Local UDP TPROXY listener port.                                                                                                                                                     |
| `ports.ssh`                                                          | `2222`                   | Destination port excluded from TPROXY redirection, added to `ports.ignore.incoming` (see [Ignored ports](#ignored-ports)). `0` adds none.                                                                                            |
| `ports.ssh_notrack` | `true` | Keeps `ports.ssh` out of conntrack with `raw` table `CT --notrack` rules, so a full conntrack table cannot drop new SSH connections (see [Ignored ports](#ignored-ports)). |
| `ports.ignore.incoming` | `[]` | Destination ports excluded from TPROXY redirection: services on this host the honeypot must not take over. At most 15 (with `ports.ssh`). |
| `ports.ignore.outgoing` | `[]` | Source ports excluded from TPROXY redirection: replies from remote services this host connects to (e.g. `53` for DNS). At most 15. |
| `rules_path`                                                         | `config/rules.yaml`      | Path to the rules file.                                                                                                                                                             |
| `addresses`                                                          | `["1.2.3.4", "5.4.3.2"]` | Public addresses used for payload sanitization.                                                                                                                                     |
| `interface`                                                          | `eth0`                   | Interface used for public IP discovery and TPROXY rule installation.                                                                                                                |
| `producers.enabled`                                                  | `false`                  | Creates the producer object.                                                                                                                                                        |
| `producers.http.enabled`                                             | `false`                  | Enables HTTP producer POSTs.                                                                                                                                                        |
| `producers.http.remote`                                              | `https://localhost:9000` | HTTP endpoint. Userinfo in the URL supplies basic auth. Userinfo and query values are redacted from error logs. Non-2xx responses are reported as errors.                          |
| `producers.hpfeeds.enabled`                                          | `false`                  | Enables hpfeeds output.                                                                                                                                                             |
| `producers.hpfeeds.host` / `.port` / `.ident` / `.auth` / `.channel` | —                        | hpfeeds broker connection.                                                                                                                                                          |
| `conn_timeout`                                                       | `45`                     | Connection deadline in seconds (also the `proxy_tcp` / `proxy_udp` idle I/O timeout).                                                                                               |
| `max_tcp_payload`                                                    | `4096`                   | Generic TCP handler threshold and `proxy_tcp` / `proxy_udp` per-direction capture cap.                                                                                              |
| `conn_table_max_entries` | `250000` | Cap on TCP connection metadata entries (about 300 bytes each). When full, the oldest half is dropped and a warning is logged; `0` or less uses the default. |
| `dial_timeout`                                                       | `5`                      | Outbound `proxy_tcp` / `proxy_udp` dial timeout in seconds.                                                                                                                         |
| `capture_traffic.enabled`                                            | `false`                  | Enables raw payload capture in `proxy_tcp` / `proxy_udp` logs and produced events. Proxying still forwards traffic when disabled.                                                   |
| `ipopts_watch.enabled`                                               | `true`                   | Passively captures inbound IPv4 TCP packets that carry IP options (IHL > 5) with an `AF_PACKET` socket and produces one `ipopts` event per flow. Needs `CAP_NET_RAW`. Soft-fails if the capture cannot open (warning logged; sensor keeps running). Not a `rules.yaml` target. See [ipopts decoded data](protocols/ipopts.md). |
| `ipopts_watch.idle_seconds`                                          | `5`                      | Seconds of silence before an `ipopts` flow is flushed (`endReason` `timeout`). |
| `ipopts_watch.max_flows`                                             | `1024`                   | Live `ipopts` flows; when full, the least recently active is flushed with `evicted` before a new one is accepted. |
| `ipopts_watch.max_frames`                                            | `32`                     | Frames kept per `ipopts` flow; reaching the cap flushes the flow with `max_frames`. |
| `ipopts_watch.snaplen`                                               | `256`                    | Bytes captured per packet for the `ipopts` watcher (IP header through early TCP). |
| `storage.max_bytes`                                                  | `1073741824`             | Total size of files handlers store with `helpers.Store` (`payloads/…`, `samples/`), summed over all folders. When a new file would not fit, the oldest stored files are deleted first, including files left by earlier runs (indexed the first time a folder is written to). Events keep the `payload_hash` of evicted files. `0` disables the limit. |
| `storage.max_files`                                                  | `100000`                 | Number of stored files, so many small payloads cannot exhaust inodes. Evicts oldest first like `storage.max_bytes`. `0` disables the limit. |
| `storage.tunnel_payloads`                                            | `true`                   | Store the bytes of CONNECT (`http`) and SOCKS tunnel reads in `payloads/`. `false` keeps them only in the event (`payload`, `payload_hash`). TLS ClientHellos read in a tunnel are never stored. |
| `pprof.enabled` | `false` | Serves Go runtime profiles under `/debug/pprof/` (heap, goroutine, CPU, trace) for memory and CPU investigations. |
| `pprof.addr` | `127.0.0.1:6060` | Listen address for `pprof`. Must be a loopback address, otherwise startup fails, because the honeypot accepts traffic on every port. Use an SSH tunnel: `ssh -L 6060:127.0.0.1:6060 <host>`, then `go tool pprof http://127.0.0.1:6060/debug/pprof/heap`. |
| `memwatch.enabled` | `false` | Samples the process RSS and, when it crosses `memwatch.threshold`, writes `goroutine.txt` (full stacks), `status.txt` (RSS next to Go runtime memory; a large `non_go_bytes_estimate` points at Spicy/cgo), `heap.pb.gz` and `allocs.pb.gz` into a new `<time>-pid<pid>-rss<MiB>` directory. Catches short memory spikes that profiles pulled by hand miss. Read with `go tool pprof -top heap.pb.gz`. |
| `memwatch.threshold` | `629145600` | RSS bytes that trigger the first dump. The watcher re-arms once RSS falls back below it. Must be > 0. |
| `memwatch.step` | `268435456` | Further RSS growth after a dump that triggers the next one within the same spike. |
| `memwatch.interval_ms` | `1000` | RSS sampling period in milliseconds. |
| `memwatch.dir` | `<var-dir>/memwatch` | Directory for dumps. |
| `memwatch.max_dumps` | `10` | Dump directories kept on disk; the oldest are removed first. |
| `recall.enabled`                                                     | `true`                   | Remembers each source IP's last visit per protocol (in memory only). A source returning after `recall.visit_gap` gets the next response variant; SIP rotates `answer`, `progress`, `auth`, `busy`, and a source that leaves an answered call's final response unACKed moves to the next of `progress`, `auth`, `busy` within the visit (see [SIP decoded data](protocols/sip.md)); SMB rotates `clean`, `clean`, `infected`, where `infected` emulates the DoublePulsar implant (see [SMB decoded data](protocols/smb.md)); telnet rotates the BusyBox architecture `arm`, `mips`, `mipsel` (see [telnet decoded data](protocols/telnet.md)); Minecraft rotates the status persona `default`, `smp`, `survival` (see [Minecraft decoded data](protocols/minecraft.md)). `false` answers every visit like the first. |
| `recall.visit_gap`                                                   | `1800`                   | Seconds without activity after which a returning source starts a new visit. Activity within the gap keeps the visit and its variant. |
| `recall.ttl`                                                         | `604800`                 | Seconds a source is remembered after it was last seen. |
| `recall.max_sources`                                                 | `65536`                  | Sources kept in memory; the least recently seen is dropped first. |
| `udp_reply_limit.enabled`                                            | `true`                   | Charges every UDP reply (handlers and `proxy_udp`) against byte and reply-count budgets for the request's source IP and global budgets, so spoofed requests cannot use the honeypot for reflection/amplification. Replies over either budget are dropped; a limited source (or global budget) logs one `Dropping UDP replies over the amplification budget` warning per minute (`limit` is `source`, `global`, `source_requests`, or `global_requests`). The produced event still contains the `write` frame. |
| `udp_reply_limit.source_rate`                                        | `512`                    | Reply bytes per second one source IP may receive. |
| `udp_reply_limit.source_burst`                                       | `8192`                   | Most reply bytes one source IP may receive at once. A reply larger than this is never sent. |
| `udp_reply_limit.global_rate`                                        | `131072`                 | Reply bytes per second to all source IPs together; caps floods spoofed across many victims. `0` disables the global byte budget. |
| `udp_reply_limit.global_burst`                                       | `1048576`                | Most reply bytes to all source IPs at once. |
| `udp_reply_limit.source_request_rate`                                | `16`                     | Replies per second one source IP may receive. |
| `udp_reply_limit.source_request_burst`                               | `32`                     | Most replies one source IP may receive at once. |
| `udp_reply_limit.global_request_rate`                                | `2048`                   | Replies per second to all source IPs together. `0` disables the global request budget. |
| `udp_reply_limit.global_request_burst`                               | `4096`                   | Most replies to all source IPs at once. |
| `udp_reply_limit.max_sources`                                        | `65536`                  | Source IPs tracked in memory; the least recently answered is dropped first. |
| `udp_reply_limit.source_prefix_v4`                                   | `32`                     | IPv4 sources in one prefix of this length share the source budgets (a flood spread over a /24 counts as one source at `24`). `0` or `32` keeps one budget per address. |
| `udp_reply_limit.source_prefix_v6`                                   | `128`                    | Same for IPv6. `0` or `128` keeps one budget per address. |
| `tcp_reply_limit.enabled`                                            | `true`                   | Charges every Write on a TCP connection (handler replies, TLS records, `proxy_tcp` traffic to the client, and any connection a handler dials itself) against byte and write-count budgets for the peer IP and global budgets. A write over either budget is not sent and fails with `guard.ErrLimited`, which ends the session; the handler still produces its event, without the refused `write` frame. A limited peer (or global budget) logs one `Dropping TCP replies over the reply budget` warning per minute (`limit` is `source`, `global`, `source_requests`, or `global_requests`). |
| `tcp_reply_limit.source_rate`                                        | `65536`                  | Bytes per second one peer IP may receive, across all its connections. |
| `tcp_reply_limit.source_burst`                                       | `1048576`                | Most bytes one peer IP may receive at once. A single write larger than this is never sent. |
| `tcp_reply_limit.global_rate`                                        | `8388608`                | Bytes per second to all peers together. `0` disables the global byte budget. |
| `tcp_reply_limit.global_burst`                                       | `33554432`               | Most bytes to all peers at once. |
| `tcp_reply_limit.source_request_rate`                                | `256`                    | Writes per second one peer IP may receive, across all its connections. |
| `tcp_reply_limit.source_request_burst`                               | `512`                    | Most writes one peer IP may receive at once. |
| `tcp_reply_limit.global_request_rate`                                | `16384`                  | Writes per second to all peers together. `0` disables the global request budget. |
| `tcp_reply_limit.global_request_burst`                               | `32768`                  | Most writes to all peers at once. |
| `tcp_reply_limit.max_sources`                                        | `65536`                  | Peer IPs tracked in memory; the least recently answered is dropped first. |
| `tcp_reply_limit.source_prefix_v4`                                   | `32`                     | IPv4 sources in one prefix of this length share the source budgets (a flood spread over a /24 counts as one source at `24`). `0` or `32` keeps one budget per address. |
| `tcp_reply_limit.source_prefix_v6`                                   | `128`                    | Same for IPv6. `0` or `128` keeps one budget per address. |
| `tcp_conn_limit.enabled`                                             | `true`                   | Caps the TCP connections one source prefix may hold open at once (`source_max`) and open per second (`source_rate`). The open cap alone does not stop a flood that reconnects as soon as it is reset; the rate bounds that churn. A connection over either limit is reset (RST, so no orphaned or TIME_WAIT socket is left behind) right after accept, before rule matching; no handler runs and no event is produced, and it takes no slot or rate token. The slot frees when the handler returns. A limited prefix logs one `Refusing TCP connections over the per-source connection limit` warning per minute per limit (`limit` is `source_conns` or `source_conn_rate`, `open` is its open count). |
| `tcp_conn_limit.source_max`                                          | `256`                    | Open connections one source prefix may hold. |
| `tcp_conn_limit.source_rate`                                         | `20`                     | New connections per second one source prefix may open. `0` disables the rate. |
| `tcp_conn_limit.source_burst`                                        | `100`                    | Most new connections one source prefix may open at once. |
| `tcp_conn_limit.max_sources`                                         | `65536`                  | Source prefixes whose rate is tracked in memory; the least recently seen is dropped first. |
| `tcp_conn_limit.source_prefix_v4`                                    | `24`                     | IPv4 peers in one prefix of this length share the cap. `0` or `32` counts per address. |
| `tcp_conn_limit.source_prefix_v6`                                    | `48`                     | Same for IPv6. `0` or `128` counts per address. |
| `produce_limit.enabled`                                              | `true`                   | Charges every event sent to producers (HTTP/Ochi, HPFeeds) against an events-per-second budget for its source prefix (`source_prefix_v4`/`_v6`) and a global one, checked before the PTR lookup and the POST. Events over budget are dropped (not an error); a limited source prefix (or the global budget) logs one `Dropping events over the produce budget` warning per minute (`limit` is `source_requests` or `global_requests`). |
| `produce_limit.source_rate`                                          | `1`                      | Events per second one source prefix may produce. |
| `produce_limit.source_burst`                                         | `30`                     | Most events one source prefix may produce at once. |
| `produce_limit.global_rate`                                          | `200`                    | Events per second from all sources together. `0` disables the global budget. |
| `produce_limit.global_burst`                                         | `1000`                   | Most events from all sources at once. |
| `produce_limit.max_sources`                                          | `65536`                  | Source IPs tracked in memory; the least recently seen is dropped first. |
| `produce_limit.source_prefix_v4`                                     | `24`                     | IPv4 sources in one prefix of this length share the source budgets (a flood spread over a /24 counts as one source at `24`). `0` or `32` keeps one budget per address. |
| `produce_limit.source_prefix_v6`                                     | `48`                     | Same for IPv6. `0` or `128` keeps one budget per address. |
| `log_limit.enabled`                                                  | `true`                   | Charges every Info log line that carries a `src_ip` (`SOCKS request`, `HTTP GET request handled: /`, `handling SIP request`, ...) against a lines-per-second budget for its source prefix and a global one. Lines over budget are dropped; Warn and Error lines, and lines without `src_ip`, always pass. A limited source prefix (or the global budget) logs one `Dropping log lines over the log budget` warning per minute, with the dropped line in `dropped_msg`. |
| `log_limit.source_rate`                                              | `1`                      | Info lines per second one source prefix may log. |
| `log_limit.source_burst`                                             | `30`                     | Most Info lines one source prefix may log at once. |
| `log_limit.global_rate`                                              | `200`                    | Info lines per second from all sources together. `0` disables the global budget. |
| `log_limit.global_burst`                                             | `1000`                   | Most Info lines from all sources at once. |
| `log_limit.max_sources`                                              | `65536`                  | Source prefixes tracked in memory; the least recently seen is dropped first. |
| `log_limit.source_prefix_v4`                                         | `24`                     | IPv4 sources in one prefix of this length share the budget. `0` or `32` keeps one budget per address. |
| `log_limit.source_prefix_v6`                                         | `48`                     | Same for IPv6. `0` or `128` keeps one budget per address. |
| `sip.reject_invites`                                                 | `2`                      | SIP (UDP, TCP and TLS): the first N new INVITE calls in the first visit of a source IP get `404 Not Found`, so toll-fraud tools go on to try more dial prefixes. Later visits (after `recall.visit_gap`) are never rejected, so a scanner sending one INVITE per visit still sees its variant's outcome. The count is kept in the recall store and starts over only once the source is forgotten (`recall.ttl` or eviction); with `recall.enabled: false` nothing is rejected. `0` answers every call. |
| `sip.register_challenge`                                             | `false`                  | SIP (UDP, TCP and TLS): answer an unauthenticated REGISTER with a `401` digest challenge in every variant; any credentials in the retry are accepted. Records the `username` and digest of REGISTER-only scanners. On UDP the challenge and retry are one event. Off keeps the immediate `200`. |
| `sip.always_auth_reject`                                             | `false`                  | SIP (UDP, TCP and TLS): with `sip.extensions` set, an unauthenticated REGISTER for an extension outside the list gets `401` instead of `404`, and the credentialed retry gets `403 Forbidden`. Named after Asterisk's `alwaysauthreject`. OPTIONS is unchanged, so enumerators still learn the list. Off keeps the `404`. |
| `sip.extensions`                                                     | empty                    | SIP (UDP, TCP and TLS): extensions that exist, comma or space separated, as numbers, names or numeric ranges (`100-120,200,1000-1010`). When set, REGISTER (by `To` user) and OPTIONS (by Request-URI user) for any other extension get `404 Not Found`, so enumerators like svwar see which extensions exist and go on to crack them; listed ones are answered as before. INVITE dial strings are not affected. Empty answers every extension alike, as chan_pjsip does. `sip.always_auth_reject` changes the unknown REGISTER from `404` to `401`/`403`. |
| `sip.answered_hold`                                                  | `300`                    | SIP (UDP, TCP and TLS): seconds an answered, ACKed call waits for its BYE before it is produced: the UDP dialog idle timeout after the ACK, and the hold of a TCP/TLS connection that ended with such a call. Dialers hang up minutes after answering, past `conn_timeout`, which still applies before the ACK. |
| `sip.record_media`                                                   | `true`                   | UDP SIP: when the honeypot answers a call with `200 OK`, RTP sent by the caller (from its signaling IP or its offer's `c=` address) to the SDP answer's port is recorded into the call's event instead of producing one `udp` event per packet: one `rtp` summary frame per stream with packet/loss counts and RFC 4733 DTMF digits, and G.711 audio saved as a WAV file under `payloads/rtp/<sha256>`. Recording is passive (nothing is sent back) and capped at 120 s of audio and 4 streams per call and 64 MiB across open calls. `false` leaves caller RTP to the `udp` catch-all. |
| `realtek.fetch_samples`                                              | `false`                  | UDP Realtek MP daemon (udp/9034, CVE-2021-35394): download the http(s) URLs an `orf;` injection passes to wget/curl into `samples/` and record their SHA-256 in `sample_hashes`. UDP sources can be forged, so a fetch only connects to public unicast addresses (no loopback, private, link-local or CGNAT space, also after redirects), at most 2 URLs per datagram, each URL once per hour (repeats reuse the hash), sharing the global in-flight download limit with telnet. `false` records the URLs only. |
| `openvpn.reply`                                                      | `false`                  | UDP OpenVPN: reply to a well-formed `P_CONTROL_HARD_RESET_CLIENT_V2` with a `P_CONTROL_HARD_RESET_SERVER_V2` (random session ID, acks the client packet ID; no tls-auth/tls-crypt) so scanners send their follow-up control packets. Malformed resets are never answered. `false` keeps the handler parse-only. |
| `smtp.hostname`                                                      | `mail.localdomain`       | TCP SMTP: the server name in the `220` greeting and the `250` HELO/EHLO reply. |
| `mssql.accept_logins` | `true` | TCP MSSQL: accept a SQL-auth login after `mssql.accept_after` failed ones from the source, then answer its SQL batches and RPCs with canned replies. `false` rejects every login. |
| `mssql.accept_after` | `3` | TCP MSSQL: SQL-auth logins from one source (across its connections within a `recall` visit) that fail before the next one is accepted. With `recall.enabled: false` only the current connection's login counts, so any value above 0 rejects every login. |
| `ssh.host_keys` | `[]` | TCP SSH: private key files (PEM or OpenSSH format) used as host keys. Empty generates RSA 3072, ECDSA P-256 and Ed25519 keys once per process, so host key fingerprints change on every restart; set this to keep them stable. |
| `ssh.shell` | `true` | TCP SSH: open the fake shell after `ssh.accept_after` password attempts from one source. `false` rejects every login. |
| `ssh.accept_after` | `3` | TCP SSH: password attempts from one source (across its connections within a `recall` visit) that fail before the next one logs in. |
| `ssh.idle_timeout` | `10s` | TCP SSH: how long a logged-in connection may stay open without a running session (a Go duration). |
| `ssh.persona` | `""` | TCP SSH: pin one persona (`ubuntu-22.04`, `ubuntu-20.04`, `ubuntu-24.04`, `debian-12`, `debian-11`) instead of picking one per source. |
| `icap.service` | `C-ICAP/0.5.10 server - Echo demo service` | TCP ICAP: the `Service` header in `OPTIONS` replies. |
| `icap.istag` | `CI0001-XXXXXXXXX` | TCP ICAP: the `ISTag` (without quotes) on every reply. The default is what an unconfigured c-icap echo service sends. |
| `tls.cert_name` | *(random, e.g. `ip-172-31-7-42`)* | CN and SAN of the shared self-signed certificate served by every `tls: true`/`auto` rule and STARTTLS. Must be a lowercase host label. When unset a cloud-style host name is generated once and persisted in `<var-dir>/tls_cert_name`, so it differs per sensor and survives restarts. |
| `rdp.computer_name`                                                  | *(random `WIN-XXXXX…`)* | TCP RDP: the NetBIOS computer name used in the NTLM Challenge TargetInfo and as the TLS certificate CN. Must be a valid NetBIOS name (≤15 chars). When unset a random `WIN-XXXXXXXXXXX` is generated once per process and reused for all sessions. |
| `pve.node_name` | *(random, e.g. `pve1`)* | TCP HTTP on tcp/8006 (Proxmox VE persona): node name in the login page title and the TLS certificate (CN `<node_name>.<domain>`, SAN). When unset one of a few common PVE hostnames is picked once per process. |
| `pve.domain` | *(random, e.g. `lan`)* | Proxmox VE persona: DNS domain of the node certificate CN. When unset one of a few common LAN domains is picked once per process. |
| `elasticsearch.node_name` | *(random, e.g. `Bucky`)* | TCP HTTP on tcp/9200 (Elasticsearch 1.4 persona): node `name` in the `/` banner, `/_nodes` and `/_cat/nodes`. When unset one of a few Marvel character names (ES 1.x's default) is picked once per process. |
| `elasticsearch.cluster_name` | `elasticsearch` | Elasticsearch persona: `cluster_name` in the banner, `/_cluster/health` and `/_nodes`. |
| `rdp.domain_name`                                                    | `WORKGROUP`              | TCP RDP: the NetBIOS domain/workgroup name used in the NTLM Challenge TargetInfo. |
| `rdp.credentials`                                                    | `[]`                     | TCP RDP: optional NLA passwords (`{username, password}`; username is ignored). Needed only for clients that offer CredSSP and not TLS — those cannot complete NLA without a password the sensor knows. A typical TLS\|CredSSP probe is answered with TLS, so any password arrives in Client Info and this list is unused. Empty (the default) is fine. Use weak placeholders only. |
| `rdp.guess_passwords`                                                | `[]`                     | TCP RDP: extra passwords tried against each CredSSP NTLMv2 Authenticate, after `rdp.credentials`. A match completes NLA and the session continues into MCS / Client Info. At most 64 entries are tried. A password on neither list still gets `STATUS_LOGON_FAILURE`: CredSSP's confirmation is sealed with a key derived from the password, so an unknown guess cannot be accepted. Use weak placeholders only. |
| `dnp3.address`                                                       | `10`                     | TCP DNP3: the outstation link address the handler answers as. `REQUEST_LINK_STATUS` gets `LINK_STATUS`; `RESET_LINK_STATES`, `TEST_LINK_STATES` and `CONFIRMED_USER_DATA` get `ACK`. Frames for any other address (including broadcast) get no reply. Link layer only: no application-layer responses. |
| `spicy.enabled`                                                      | `true`                   | Initializes Spicy/HILTI and enables Spicy-backed paths (HTTP parsing, TCP-payload protocol detection). Set `false` if you build without Spicy or want the Spicy-free dispatch path. |

```yaml
rdp:
  credentials:
    - username: administrator
      password: Password1
  guess_passwords:
    - Password1
    - "123456"
```

### Ignored ports

Glutton installs one TPROXY rule per protocol in the `mangle` `PREROUTING` chain. Ports listed here are skipped by it, so that traffic reaches the host instead of the honeypot:

```
-i eth0 -p tcp -m state ! --state ESTABLISHED,RELATED -m multiport ! --dports 22,8022 -m multiport ! --sports 53 -j TPROXY --on-port 5000 --on-ip 127.0.0.1
```

- `ports.ignore.incoming` (plus `ports.ssh`) becomes `! --dports`: new connections to these ports on the host are not redirected.
- `ports.ignore.outgoing` becomes `! --sports`: packets from these remote ports are not redirected, for services the host itself talks to whose replies conntrack does not mark as established.

Each list is sent to iptables `multiport`, which takes at most 15 ports; Glutton refuses to start with more. The same lists are used to remove the rule on shutdown, so don't edit them while Glutton runs.

`ports.ssh` is also exempted from connection tracking, unless `ports.ssh_notrack` is `false`:

```
-t raw -A PREROUTING -i eth0 -p tcp --dport 22 -j CT --notrack
-t raw -A OUTPUT -o eth0 -p tcp --sport 22 -j CT --notrack
```

A busy sensor can fill the conntrack table (`nf_conntrack: table full, dropping packet` in `dmesg`), and the kernel then drops new connections on every port, including sshd, which makes SSH and deploys hang. Untracked SSH packets bypass the table. Set `ports.ssh_notrack: false` if the host firewall accepts SSH only with `--ctstate ESTABLISHED`, because untracked packets are in state `UNTRACKED` and such a firewall drops them. The rules are removed on shutdown.

`ports.ssh` is your management sshd port, so your SSH session survives. Both `ports.ssh` and the CLI flag `--ssh` need to match the port your sshd actually listens on — otherwise the management port will be redirected into the honeypot and you'll lock yourself out.

## Rules

Rules decide which handler receives a redirected TCP connection or UDP packet. They're parsed by `rules/rules.go` and evaluated in order, **first match wins**, so put specific rules before broad catch-alls.

`match` is a filter in [pcap-filter](https://www.tcpdump.org/manpages/pcap-filter.7.html) syntax, evaluated in Go against the connection's protocol, addresses and ports. It supports the part of the language a TCP or UDP flow can answer:

- protocols: `ip`, `ip6`, `tcp`, `udp` (and `sctp`, `icmp`, `icmp6`, which never match a redirected flow);
- `host ADDR`, `net CIDR` (or a full address), `port N`, `portrange A-B`, with an optional `ip`/`ip6` (host, net) or `tcp`/`udp`/`sctp` (port, portrange) qualifier and an optional `src`, `dst`, `src or dst` or `src and dst` qualifier;
- `and`/`&&`, `or`/`||`, `not`/`!` and parentheses.

As in libpcap, `and` and `or` have equal precedence and group left to right (`port 80 or 81 and tcp` is `(port 80 or port 81) and tcp`; use parentheses), and a number with a leading `0` is octal. Anything else, such as port or host names, partial networks (`net 10`), byte offsets (`tcp[13]`), `len`, or link-layer primitives, is rejected when the rules load instead of silently never matching.

To list several ports, write `tcp dst port 23 or 2323`: a bare number inherits the `tcp dst port` qualifiers. Don't write `tcp dst port 23 or port 2323`. A bare `port 2323` matches any protocol and either direction, so a client whose *source* port happens to be 2323 would hit the rule too.

### Rule shape

```yaml
rules:
  - name: Telnet filter
    match: tcp dst port 23 or 2323 or 23231
    type: conn_handler
    target: telnet
  - match: tcp dst port 443
    type: proxy_tcp
    target: 127.0.0.1:443
    produce: false
  - match: udp dst port 443
    type: proxy_udp
    target: 127.0.0.1:443
    produce: false
```


| Field     | Required | Description                                                                          |
| --------- | -------- | ------------------------------------------------------------------------------------ |
| `name`    | no       | Human-readable label. `Rule.String()` returns the `match` expression, not this name. |
| `match`   | yes      | Filter expression in pcap-filter syntax (see above), compiled once at load.          |
| `type`    | yes      | `conn_handler`, `proxy_tcp`, or `proxy_udp`.                                         |
| `target`  | yes      | Handler key for `conn_handler`; `host:port` upstream for `proxy_tcp` / `proxy_udp`.  |
| `produce` | no       | When `false`, matching sessions are not sent to producers. Defaults to `true`.       |
| `tls`     | no       | `conn_handler` only. `true`: the sensor terminates TLS (self-signed RSA cert, or an ECDSA P-256 one for clients that cannot verify RSA) before the handler runs, so the handler sees plaintext (implicit TLS such as POP3S on 995); on tcp/8006 the certificate is the Proxmox VE node certificate (see `pve.node_name`); a failed handshake produces one event with the raw client bytes as `payload` and the handler is not run. `auto`: wait up to 500 ms for the client's first bytes; a TLS handshake record (`16 03 00`–`04`, or TLCP `16 01 01`) is terminated as with `true`, anything else (plaintext, or a silent client) goes to the handler unchanged. Use `auto` on client-first ports that carry both (MongoDB, MQTT, Proxmox VE on 8006, Nexpose on 3780, Docker on 2375/2376, cPanel & WHM on 2082/2083/2086/2087/2095/2096); on server-first protocols it delays the greeting by up to 500 ms. The ClientHello, SNI, ALPN, version and cipher go in the event's `tls` field. |


### Rule types

`**conn_handler**` — `target` is a handler key. Current TCP keys: `smtp`, `rdp`, `smb`, `dcerpc`, `ftp`, `sip`, `rfb`, `spice`, `telnet`, `mqtt`, `iscsi`, `bittorrent`, `memcache`, `jabber`, `pop3`, `imap`, `whois`, `ident`, `jdwp`, `rsync`, `dns`, `rpcbind`, `nfs`, `acpp`, `adb`, `mongodb`, `mssql`, `firebird`, `postgres`, `redis`, `minecraft`, `rcon`, `socks`, `http`, `mcp`, `modbus`, `dnp3`, `enip`, `opcua`, `gearman`, `rocketmq`, `nettcp`, `mctp`, `nvms9000`, `pcom`, `dahua`, `tuya`, `sofia`, `bgp`, `cassandra`, `cql`, `rtsp`, `dicom`, `hl7`, `icap`, `ipp`, `ssh`, `slp`, `proxy_tcp`, `tcp`. UDP keys: `sip`, `openvpn`, `mdns`, `dns`, `l2tp`, `raknet`, `kerberos`, `coap`, `ike`, `nbns`, `a2s`, `steam`, `ddp`, `rtps`, `knx`, `bacnet`, `enip`, `slp`, `radius`, `itp`, `rip`, `tftp`, `dht`, `ntp`, `stun`, `snmp`, `dtls`, `wsdiscovery`, `hiflying`, `sadp`, `rpcbind`, `wdb`, `realtek`, `pcanywhere`, `mssql_browser`, `proxy_udp`, `udp`. If the target isn't registered, the listener accepts the connection but no handler runs.

`**proxy_tcp**` — forwards a matched TCP connection to an upstream `host:port`. The address is parsed at rule-load time and stored in rule metadata; at dispatch the proxy handler dials it and pipes bytes both directions. Tunable via `dial_timeout`, `conn_timeout`, `max_tcp_payload`, and `capture_traffic.enabled` in the main config.

`**proxy_udp**` — forwards matched UDP datagrams to an upstream `host:port`, keeping a short-lived flow (keyed by client and original destination) so multi-packet protocols such as QUIC/HTTP3 work. Replies are sent back via TPROXY-sourced `ReplyUDP`. Uses the same `dial_timeout`, `conn_timeout`, `max_tcp_payload`, and `capture_traffic.enabled` knobs as `proxy_tcp` for dial/idle timing and optional sample capture.

### Catch-all interaction with Spicy

The default rules end with `match: tcp` → `target: tcp`, the generic TCP handler peeks at the initial bytes and routes RDP X.224 Connection Requests (TPKT version 3, a TPKT length from 11 to 1024 that agrees with the X.224 length indicator, TPDU type CR) to `rdp` on any port, with or without Spicy, and connections whose first bytes are `SSH-` to `ssh` on any port. Every such detector (SSH, SOCKS, RDP, MSSQL, Firebird, PostgreSQL, ADB, Minecraft, RTSP, SMB, HTTP) is evaluated on the first bytes, and if more than one matches, the target is picked at random and remembered per source IP and destination port (see `recall`), so the same source gets the same target until its visit ends (`recall.visit_gap`). The UDP catch-all behaves the same way. Only when none match, it uses the spicy parser to detect HTTP or MongoDB payloads, if detected traffic is routed to a specific handler otherwise it fallback to generic TCP handler. Detected HTTP that fails Spicy request parsing also falls back to the generic TCP handler. HTTP request lines targeting `/mcp` or `/sse` are routed to the `mcp` handler (Streamable HTTP JSON-RPC) so sessions can continue past `initialize`.

UDP catch-all (`match: udp` → `target: udp`) routes datagrams that start with a SIP request line (`METHOD sip:|sips:|tel:… SIP/2.0`) or status line (`SIP/2.0 NNN`) to `sip` on any port, so SIPVicious-style scans of non-5060 ports get the same replies as `udp dst port 5060`. It also peeks for the RakNet offline magic (`00ffff00fefefefefdfdfdfd12345678`) and routes matching datagrams to `raknet` regardless of destination port. A dedicated `udp dst port 19132` rule also maps to `raknet` before the catch-all. The same catch-all peeks DER APPLICATION 10/12 (AS-REQ/TGS-REQ) and routes those datagrams to `kerberos`; `udp dst port 88` maps to `kerberos` before the catch-all. CoAP version-1 GET/POST/PUT/DELETE datagrams (TKL ≤ 8) are rerouted to `coap`; `udp dst port 5683` maps to `coap` before the catch-all. RTPS (DDS) datagrams (`RTPS` magic, major version 2) are rerouted to `rtps`; `udp dst port 7400`/`7401`/`7410`/`7411` map to `rtps` before the catch-all. Valve Source Engine queries (`ffffffff` followed by `T`/`U`/`V`/`W`/`i`) are rerouted to `a2s`; `udp dst port 27015` maps to `a2s` before the catch-all. Steam Remote Play discovery datagrams (magic `ffffffff214c5fa0`) are rerouted to `steam` (parse-only); `udp dst port 27036` maps to `steam` before the catch-all. PlayStation Device Discovery Protocol requests (`SRCH`/`WAKEUP`/`LAUNCH * HTTP/1.1`) are rerouted to `ddp`; `udp dst port 987 or 9302` maps to `ddp` before the catch-all. KNXnet/IP datagrams (`06 10` header, a request service type, and a total length equal to the datagram length) are rerouted to `knx`; `udp dst port 3671` maps to `knx` before the catch-all. BACnet/IP datagrams (BVLC type `81`, a known BVLC function, a length equal to the datagram, and NPDU version 1 where an NPDU follows) are rerouted to `bacnet`; `udp dst port 47808` maps to `bacnet` before the catch-all. RIPv1/RIPv2 requests and responses (version 1 or 2, zero header word, length 4 + 20·n with up to 25 entries, AFI 0/2 and metric 1–16) are rerouted to `rip`; `udp dst port 520` maps to `rip` before the catch-all. WS-Discovery SOAP envelopes (XML naming the 2005/04 or 2009/01 discovery namespace) are rerouted to `wsdiscovery`; `udp dst port 3702` maps to `wsdiscovery` before the catch-all. The Hi-Flying Wi-Fi module discovery password (`HF-A11ASSISTHREAD`) is rerouted to `hiflying`, as are `+ok`/`AT+…` datagrams from a source that sent it in the last 5 minutes; `udp dst port 48899` maps to `hiflying` before the catch-all. Hikvision SADP discovery (an un-namespaced XML `<Probe>` with `<Types>`) is rerouted to `sadp` on any port; `udp dst port 37020` maps to `sadp` before the catch-all. TFTP RRQ/WRQ requests (opcode 1/2, NUL-terminated filename, a netascii/octet/mail mode, optional option pairs) are rerouted to `tftp`; `udp dst port 69` maps to `tftp` before the catch-all. BitTorrent DHT (BEP 5) queries (bencoded `y=q` with `ping`/`find_node`/`get_peers`/`announce_peer`) are rerouted to `dht`; `udp dst port 6881` maps to `dht` before the catch-all (distinct from TCP `bittorrent` peer handshake on 6969). DTLS ClientHello records (content type 22, version `fe ff`/`fe fd`, epoch 0, an unfragmented ClientHello that fits the datagram) are rerouted to `dtls` on any port; there is deliberately no port rule because DTLS ports are arbitrary. EtherNet/IP list requests (ListIdentity, ListServices or ListInterfaces with status 0 and an encapsulation length equal to the rest of the datagram) are rerouted to `enip` on any port; `udp dst port 44818` maps to `enip` before the catch-all. SLPv2 (`udp dst port 427`, and `tcp dst port 427` for the TCP framing) maps to `slp` by port only; there is no catch-all peek. RADIUS (`udp dst port 1812 or 1813`) maps to `radius` by port only; there is no catch-all peek. SNMPv1/v2c/v3 messages (an outer SEQUENCE spanning the datagram, version 0/1/3, a community string and a PDU tag 0xA0-0xA7, or the v3 msgGlobalData SEQUENCE) are rerouted to `snmp` on any port; `udp dst port 161` maps to `snmp` before the catch-all. NTP requests (a 48-byte version 3/4 client packet, a mode 6 control request with a known opcode, or a mode 7 private request with implementation 0/2/3 and a known request code) are rerouted to `ntp` on any port; `udp dst port 123` maps to `ntp` before the catch-all. STUN messages (top two bits zero, magic cookie `2112a442`, a 4-byte aligned length equal to the rest of the datagram) are rerouted to `stun` on any port; `udp dst port 3478` maps to `stun` before the catch-all. Realtek MP daemon commands (`orf` followed by `;`, `|`, `&`, `$(`, a backtick, a line break or nothing) are rerouted to `realtek` on any port; `udp dst port 9034` maps to `realtek` before the catch-all. pcAnywhere discovery (`udp dst port 5632`) maps to `pcanywhere` by port only; there is no catch-all peek. SQL Server Browser requests (`udp dst port 1434`) map to `mssql_browser` by port only; there is no catch-all peek.