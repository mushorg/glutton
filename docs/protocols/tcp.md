# `tcp` decoded data

Transport: TCP. Shared encodings and frame fields are described in [Logging and producers](../logging.md#decoded-data).

**`decoded`:** Array of per-direction frames: `direction`, `command`, `status`, `payload`, `payload_hash`, `shellcode` (heuristic indicators matched in a read payload, when any), `username` and `password` (a credential guess parsed from the read, in plaintext: the KMP login PIN, an AMI `Login`'s `Username` and `Secret`), and on `tls-clienthello` / `tls-alert` reads `tls_version`, `cipher_suites`, `extensions`, `groups`, `sni`, `alpn`, `ja3`, `ja3n`, `ja4`, `ja4_r`. A completed or partial TLS termination adds a `write` with `status` `tls-handshake` holding the server flight (and any fatal alert). When a handshake write failed, that frame also has `error` (`reply over budget` when the `tcp_reply_limit` guard dropped it, otherwise `write failed`) and may have no `payload`.

## Session flow

Catch-all handler. A plaintext HTTP request (a known method token and its space, e.g. `GET `, `POST `, `PROPFIND `) never reaches it: the dispatcher routes HTTP on any port to the `http` handler (MCP paths to `mcp`), with or without Spicy. Each client message is one `read` frame (capped by `max_tcp_payload`) and gets one reply, for up to 4 messages per connection.

The connection ends with one of these `endReason` values:

- `max_frames`: the handler hangs up after the 4th message.
- The handler also hangs up after a reply that ends the session on a real service (`http`, which sends `Connection: close`) or after a silent one.
- `client_close`: the client closed after a reply. The handler waits for a next message, so a client that goes quiet ends with `timeout` instead.

## Choosing the reply

The reply is a canned service response from `protocols/tcp/banners` (from honeytrap, per mushorg/glutton#53). It is picked in this order:

1. **Payload signature.** Sets `command` on the read. Every signature is checked; if more than one matches, one of them is picked at random.
2. **Destination port.**
3. **Random bytes** otherwise.

Writes set `status` to the response name or `random`.

### Payload signatures

| Client sends | Response | Reply |
| --- | --- | --- |
| `SSH-` | `ssh` | SSH banner. The catch-all dispatcher routes `SSH-` to the [`ssh`](ssh.md) handler first, so this only applies when another dispatcher's fallback (e.g. `mctp`, `rtsp`) hands SSH to the catch-all |
| TLS handshake record (`16 03 00`–`04`, or TLCP `16 01 01` from GmSSL/Tongsuo) that is not a complete ClientHello | `tls-alert` | fatal TLS alert, then the connection is closed |
| Complete TLS ClientHello | `tls-clienthello` | TLS handshake, see [TLS ClientHello](#tls-clienthello) |
| HTTP/2 client preface `PRI * HTTP/2.0` (h2c prior knowledge) | `http2-settings` | nginx-style SETTINGS, WINDOW_UPDATE, SETTINGS ACK and GOAWAY (NO_ERROR) on stream 0 |
| HTTP/2 SETTINGS frame on stream 0 after the preface, ACK flag clear | `http2-client-settings` | SETTINGS ACK |
| HTTP/2 SETTINGS frame on stream 0, ACK flag set | `http2-settings-ack` | none, the connection stays open |
| HTTP/2 GOAWAY frame on stream 0 | `http2-goaway` | none, the connection closes |
| Oracle TNS CONNECT (packet type `01`, version 300–319, connect descriptor in the packet) | `tns-refuse` | Oracle 19c listener REFUSE (`ERR=12504`, `VSNNUM=318767104`), then the connection closes |
| X11 connection setup | `x11-denied` | Setup Failed reply "No protocol specified" in the client's byte order |
| LDAP root DSE search (empty base, scope baseObject) | `ldap-rootdse` | OpenLDAP-style SearchResultEntry plus SearchResultDone, echoing the messageID |
| LDAP simple BindRequest, anonymous (empty name and password) | `ldap-bind` | BindResponse `success`, echoing the messageID |
| LDAP simple BindRequest with a name or password | `ldap-bind-invalid` | BindResponse `invalidCredentials` (49), echoing the messageID; the credentials are in the `read` frame |
| Bitcoin mainnet P2P message (magic `f9 be b4 d9`, NUL-padded printable command) | `bitcoin-<command>` (`bitcoin` for an unlisted command) | `version` gets a Bitcoin Core 28.1 `version` (protocol 70016, current timestamp, start height grown from the 2024 halving, zeroed addresses) plus `verack`; a `ping` gets a `pong` with its nonce; other messages get no reply and the connection stays open |
| Litecoin mainnet P2P message (magic `fb c0 b6 db`, same framing as Bitcoin) | `litecoin-<command>` (`litecoin` for an unlisted command) | `version` gets a Litecoin Core 0.21.4 `version` (protocol 70015, MWEB service bit, current timestamp, start height grown from the August 2023 halving at 2.5 minutes per block, zeroed addresses) plus `verack`; a `ping` gets a `pong` with its nonce; other messages get no reply and the connection stays open |
| Dogecoin mainnet P2P message (magic `c0 c0 c0 c0`, same framing as Bitcoin; Shodan sends a `version` with user agent `/python-dogecoin-node-check:0.1/` to tcp/22556) | `dogecoin-<command>` (`dogecoin` for an unlisted command) | `version` gets a Dogecoin Core 1.14.9 `version` (protocol 70015, `/Shibetoshi:1.14.9/`, NODE_NETWORK and NODE_BLOOM, current timestamp, start height grown from block 5,000,000 in December 2023 at one block per minute, zeroed addresses) plus `verack`; a `ping` gets a `pong` with its nonce; other messages get no reply and the connection stays open |
| Niagara Fox hello (`fox a <n> -1 fox hello` header line) | `niagara-fox-hello` | Niagara AX 3.8 JACE station hello (`fox a 0 -1 fox hello`, QNX 6.5.0, a 192.168.1.x LAN address, `hostId`/`vmUuid`/`station.name` drawn once per run, empty BOG `sys.info`) |
| TeamViewer `CMD_PING` (`17 24 10`, LE u16 length, body; Shodan sends `17 24 10 04 00 00 00 00 00`) | `teamviewer-pingok` | `CMD_PINGOK` `17 24 11 04 00 00 00 00 00` |
| TACACS+ AUTHEN START (`c0`/`c1` `01 01`, flags, session_id, u32 body length equal to the bytes after the header; Shodan sends the header alone) | `tacacs-authen-error` | tac_plus F4.0.4 AUTHEN REPLY: client's version and session_id, seq 2, flags 0, status ERROR ("Invalid AUTHEN/START packet (too short)" or "(check keys)") encrypted with a random per-process key, then the connection closes |
| PJL command (`@PJL ...`, optionally after the `1b 25 2d 31 32 33 34 35 58` UEL; Shodan sends `@PJL INFO STATUS`, nmap `@PJL INFO ID`) | `pjl` | HP LaserJet Pro M404dn: `INFO ID` gets the quoted model, `INFO STATUS` gets `CODE=10001 DISPLAY="Ready" ONLINE=TRUE`, other commands are echoed; replies end with a form feed |
| WebLogic T3 hello (`t3 <version>\nAS:..\nHL:..\n\n`) | `weblogic-t3` | Replies `HELO:12.2.1.4.0.false\nAS:2048\nHL:19\n\n` (format from public T3 tooling, unverified); later T3 frames are recorded |
| NoMachine client version line `NXSH-<dotted version>` + LF or CRLF (nmap's NoMachine probe sends `NXSH-5.6.7\n` to tcp/4000) | `nomachine-nx` | NoMachine 9.7.3 nxd version line `NXD-9.7.3\n` (nmap `nomachine-nx`); later client messages are recorded |
| LibreOffice Impress Remote pairing request `LO_SERVER_CLIENT_PAIR\n<device>\n<PIN>\n\n` (Shodan and nmap send it to tcp/1599 with PIN `0000`) | `impress-remote` | `LO_SERVER_VALIDATING_PIN\n\n` (PIN not confirmed yet; nmap `impress-remote`); the connection stays open and later client messages are recorded |
| ZooKeeper four-letter command `srvr` (also `stat`/`stats`, which nmap's `stats\r\n` probe reaches; bare command only) | `zookeeper-srvr` | ZooKeeper 3.6.3 standalone `srvr` block (`Zookeeper version:` … `Node count: 5`, bare LF; version and build strings unverified); the connection closes after the reply |
| Xiongmai/HiSilicon DVR backdoor `OpenTelnet:OpenOnce` (bare, as Shodan sends it, or with the public PoC's 1-byte length prefix; trailing NUL/CR/LF allowed) | `xiongmai-randnum` | `randNum:` + 8 random decimal digits, the macGuarder/dvrHelper challenge (no terminator); the challenge is never verified, see port 9530 |
| SCPI identification query `*IDN?` (case-insensitive, optional CR/LF; scanners send `*IDN?\n` to tcp/5025) | `scpi-idn` | Keysight 34465A identity line `Keysight Technologies,34465A,MY57502461,A.03.01-03.15-03.01-00.52-03-02\n` (IEEE 488.2 field layout; serial and firmware unverified) |
| JSON-RPC 2.0 in `Content-Length: N\r\n\r\n` framing (LSP base protocol, also used by MCP servers bridged from stdio; Shodan sends `{"params": {}, "jsonrpc": "2.0", "id": 1, "method": "initialize"}` to tcp/2087). Every message in the read must be complete and carry `"jsonrpc":"2.0"` and a method | `jsonrpc` | One framed reply per request, echoing its id, from the same generic MCP server persona as the [`mcp`](mcp.md) handler: `initialize` gets `protocolVersion` (the client's, else `2025-06-18`), tools/resources/prompts capabilities and `serverInfo` `mcp` 1.0.0; `ping`, `tools/list` (one `echo` tool), `resources/list` and `prompts/list` get results; other methods get error -32601 `Method not found`. Notifications get no reply and the connection stays open |
| Erlang epmd `NAMES_REQ` (exactly `00 01 6e`, nmap's `epmd` probe; Shodan sends it to tcp/4369) | `epmd-names` | RabbitMQ broker's epmd: port `00 00 11 11` then `name rabbit at port 25672\n`; the connection closes after the reply |
| Erlang epmd `PORT_PLEASE2_REQ` (`00 <len> 7a <node name>`, length covering the rest) | `epmd-port2` | `PORT2_RESP` for `rabbit` (port 25672, normal node, TCP, distribution versions 6..5, no extra) or result `1` (not found) for any other name; the connection closes after the reply |
| MSMQ (MS-MQQB) EstablishConnection: BaseHeader `10 .. .. .. "LIOR"` with LE PacketSize equal to the read (572), InternalHeader packet type 2 (QueueJumper / CVE-2023-21554 scanners send it to tcp/1801) | `msmq-establish` | The packet echoed with a fixed queue manager GUID as ServerGuid; the connection stays open (layout from the spec, unverified against a live server) |
| MSMQ ConnectionParameters (32-byte packet, InternalHeader packet type 3) | `msmq-connection-parameters` | The packet echoed back |
| Check Point FireWall-1 topology hello (exactly `51 00 00 00 00 00 00 21`, Metasploit `checkpoint_hostname`; scanners send it to tcp/264) | `fw1-topology-hello` | `Y\0\0\0` (accepted); the connection stays open |
| Check Point topology `securemote` request (exactly `00 00 00 0b` + `securemote\0`) | `fw1-topology-securemote` | The gateway's ICA DN `CN=cpgw-edge01,O=cpmgmt01..k7x3qa` as a BE u32 length (NUL included) and a NUL-terminated string (framing unverified), which leaks the gateway and management host names; the connection closes after the reply |
| SAProuter message without its NI length prefix (`ROUTER_ADM\0`, `NI_ROUTE\0`, `NI_PING\0`; Shodan sends a bare 35-byte `ROUTER_ADM` info request to tcp/3299) | `saprouter-too-big` | `NI_RTERR` "Network packet too big" (rc -93) quoting the first 4 bytes as the rejected NI length (`NiBufIIn: message length 1380930900 exceeds max (10024)` for `ROUT`), with the current time and a per-run host in `SAProuter 40.4 (SP3) on '<host>'`; the connection closes after the reply |
| Kamstrup Meter Protocol GetRegister (KMP, tcp/1025: `80`, address `3f`, CID `10`, count, BE u16 register IDs, CRC-16/CCITT, `0d`, with `06 0d 1b 40 80` stuffed as `1b <b^ff>`; the read must be only complete CRC-valid frames, several may be pipelined; Shodan reads registers 1, 2, 13, 14, 1054, 1055) | `kamstrup-getregister` | One `40 3f 10` reply per frame with unit, length, SiEx and value for each known register (energy import/export in kWh at 0.1 and 0.0001 resolution, voltage L1/L2); import grows from a per-run base with a per-run load, voltage jitters 226..235 V; unknown registers are left out |
| KMP login (CID `92`, BE u16 PIN) | `kamstrup-login` | `40 3f 92 01` (denied); the PIN is recorded as `password` on the read |
| A CRC-valid KMP frame for another address or command | `kamstrup` | None, the connection stays open |
| IEC 60870-5-104 U-format frames only (`68 04 <ctrl> 00 00 00`, several may be pipelined; Shodan sends TESTFR act `68 04 43 00 00 00` to tcp/2404) | `iec104-testfr` / `iec104-startdt` / `iec104-stopdt` (named after the first act frame) | One confirmation per act frame: TESTFR con `68 04 83 00 00 00`, STARTDT con `68 04 0b …`, STOPDT con `68 04 23 …` |
| IEC 104 U-format confirmations only (`0b`, `23`, `83`) | `iec104` | None, the connection stays open |
| OpenFlow messages (8-byte `ofp_header`, version 1.0–1.5, lengths cover the read exactly) that include an `OFPT_HELLO` (Shodan sends `04 00 00 08 ff ff ff ff` to tcp/6633) | `openflow-hello` | Controller HELLO (1.3 header, version bitmap {1.0, 1.3}) then `OFPT_FEATURES_REQUEST` in the negotiated version |
| The same HELLO when no version is in common | `openflow-hello-failed` | HELLO then `OFPT_ERROR` HELLO_FAILED/INCOMPATIBLE, then the connection closes |
| OpenFlow messages that include an `OFPT_ECHO_REQUEST` (no HELLO) | `openflow-echo` | `OFPT_ECHO_REPLY` with the same xid and body |
| MELSEC-Q CPU model read, the exact 41-byte Redpoint `melsecq-discover` query (`57 00 00 00 00 11 11 07 00 00 ff ff 03 00 00 fe …`; Censys sends it to non-default ports such as tcp/2103) | `melsec-cpuinfo` | 60-byte reply: the query header with subheader `d7` and a recomputed LE length at offset 19, zero end code, then the space-padded CPU model `Q03UDECPU` at offset 42 and a zero model code (header layout unverified) |
| ProConOS info request, exactly the 10-byte nmap `proconos` / Redpoint `proconos-info` probe `cc 01 00 0b 40 02 00 00 47 ee` (sent to tcp/20547) | `proconos-info` | 99-byte reply nmap identifies as `ProConOS 3.0.1040`: header `cc 01 00 63 40 02 92 00` and `V3.0`, the runtime `ProConOS V3.0.1040 Oct 29 2002` at offset 12, PLC type `ILC 350 ETH` at offset 44, then the NUL-terminated project `MAINPRO`, boot project `MAINPRO` and source flag `Exist` from offset 77 (bytes 2-4 unverified) |
| Cisco Smart Install probe, exactly the 24-byte Talos `smi_check.py` request `00000001 00000001 00000004 00000008 00000001 00000000` (sent to tcp/4786) | `smart-install` | The 24-byte reply `smi_check.py` treats as an exposed Smart Install client: `00000004 00000000 00000003 00000008 00000001 00000000` |
| Apple lockdownd `QueryType` request: a BE u32 length equal to the rest of the read, then an XML plist with `Request` `QueryType` (Shodan sends one with `Label` `iTunesHelper` to tcp/62078) | `lockdownd-querytype` | Length-prefixed XML plist `{Request: QueryType, Type: com.apple.mobile.lockdown}`, the reply libimobiledevice accepts as an iOS device; the connection stays open |
| `MGLNDD_<ip>_<port>` scanner probe | `mglndd` | None |
| Bracket-framed probe: `00 00 00`, `[<n>]\0` with n covering the rest, a NUL-terminated tag, then `[<n>]\0<n bytes>` fields (Shodan sends `[38]\0d\0` + three base64 "Remote"/"remote" fields to tcp/55000; target service unidentified) | `bracket-probe` | None |
| Malformed request line `HTTP/1.1 GET /dns?`, optionally followed by one NUL (Shodan sends it with the NUL to tcp/444; target service unidentified) | `dns-query-probe` | None |

### Port responses

| Port | Response | Notes |
| --- | --- | --- |
| 37 | `time` | RFC 868 time server: the seconds since 1900-01-01 as 4 big-endian bytes (nmap: `time`, 32 bits), sent as the reply to any client bytes (scanners send a CRLF pair) or to a client that stays silent for 2s; the connection closes after it |
| 49 | `tacacs` | Sends nothing, as tac_plus does with a bad header; AUTHEN STARTs get `tacacs-authen-error` |
| 80 | `http` | Only for non-HTTP input; HTTP requests go to the `http` handler |
| 135 | `dcerpc` | Sends nothing and closes, as rpcss does with bytes that are not a DCE/RPC PDU. A DCE/RPC bind or request on any port goes to the [`dcerpc`](dcerpc.md) handler. Older sensors sent a static bind ack (`dcerpc-bind-ack`) to every message |
| 139 | `netbios-session` | |
| 162 | `snmptrap` | SNMP trap receiver over TCP (RFC 3430). Sends nothing but keeps the connection open, as a receiver does since it never answers a Trap; research scanners send a bare newline |
| 264 | `fw1-topology` | Check Point FireWall-1 SecuRemote topology (nmap-services calls the port `bgmp`). Sends nothing and closes on bytes that are not a topology hello; the hello gets `fw1-topology-hello` and the `securemote` request `fw1-topology-securemote` |
| 389 | `ldap` | Sends nothing, as an LDAP server does with input it cannot parse |
| 988 | `port-988` | No registered service, and the product behind it is unconfirmed. Sends nothing but keeps the connection open, so the bare newline research-scanner probe (also sent to 8092) is recorded instead of answered with random bytes; HTTP requests go to the `http` handler |
| 989 | `ftps-data` | FTP data over implicit TLS. Sends nothing but keeps the connection open, as a TLS listener does while it waits for a full record header (the bare newline research-scanner probe); a ClientHello is terminated by the catch-all first |
| 1433 | `mssql-prelogin` | Only on sensors without the `mssql` rule, and only for the first message; the next one (a LOGIN7) ends the session instead of getting the PRELOGIN reply again. A TDS PRELOGIN on any port goes to the [`mssql`](mssql.md) handler |
| 2404 | `iec104` | IEC 60870-5-104. Sends nothing but keeps the connection open, so I-format ASDUs (general interrogation) and other bytes are recorded instead of answered with random bytes; U-format frames get `iec104-*` |
| 3299 | `saprouter-timeout` | `NI_RTERR` "connection timed out" (rc -5, `no route received within 5s`), which nmap reports as `SAProuter 40.4 SP3`: sent to a client that stays silent for 2s, or as the reply to bytes that match no signature; the connection closes after it |
| 4222 | `nats-info` | See [Server-first banners](#server-first-banners) |
| 4321 | `rwhois` | See [Server-first banners](#server-first-banners) |
| 4369 | `epmd` | Sends nothing and closes, as epmd does with a request it cannot parse; `NAMES_REQ` and `PORT_PLEASE2_REQ` get `epmd-names` / `epmd-port2` |
| 1801 | `msmq` | Sends nothing and closes, as an MSMQ queue manager does with bytes that are not a session packet; EstablishConnection gets `msmq-establish` |
| 1911 | `niagara-fox` | Sends nothing and hangs up on bytes that are not a Fox hello (including Fox messages after the hello), as a Niagara station does before a session is open |
| 4444 | `cmd-shell` | See [Server-first banners](#server-first-banners) |
| 4449 | `port-4449` | No common service (only the rarely open IANA `privatewire`), and the product behind it is unconfirmed. Sends nothing but keeps the connection open, so the bare newline research-scanner probe is recorded instead of answered with random bytes; HTTP requests go to the `http` handler |
| 4899 | `radmin` | |
| 5025 | `scpi` | SCPI raw socket on a test and measurement instrument. Sends nothing but keeps the connection open, as an instrument does with commands that are not queries; `*IDN?` gets `scpi-idn` |
| 5555 | `adbd` | Android adbd over TCP, for bytes that are not ADB (the `adb` rule sends `CNXN` and smart-socket clients to the `adb` handler first). Sends nothing but keeps the connection open, as adbd does while it waits for the rest of a 24-byte message header (the bare newline research-scanner probe) |
| 5938 | `teamviewer-identify` | See [Server-first banners](#server-first-banners) |
| 6633, 6653 | `openflow` | OpenFlow controller. Sends nothing but keeps the connection open for a switch's other messages (FEATURES_REPLY, PACKET_IN); HELLO and ECHO_REQUEST get `openflow-*` |
| 7777 | `oracle-http-server` | Oracle HTTP Server (Apache-based, its default port in Oracle Application Server / Fusion Middleware). Sends nothing but keeps the connection open, as Apache does when it skips a leading bare newline (the usual research-scanner probe) and waits for a request line; HTTP requests go to the `http` handler |
| 8009 | `ajp-404` | |
| 8024 | `port-8024` | No registered service, and the product behind it is unconfirmed. Sends nothing but keeps the connection open, so the `TST`-framed scanner probe (`TST ` + `00 00 00` + CRLF CRLF, also sent to 4321 and 4444) and any follow-up are recorded instead of answered with random bytes; HTTP requests go to the `http` handler |
| 8090 | `confluence` | Atlassian Confluence Server/Data Center (its default HTTP port, bundled Tomcat). Sends nothing but keeps the connection open, as Tomcat does when it skips leading blank lines (the bare CRLF research-scanner probe) and waits for a request line; HTTP requests go to the `http` handler |
| 8092 | `port-8092` | No registered service, and the product behind it is unconfirmed. Sends nothing but keeps the connection open, so the bare newline research-scanner probe (also sent to 988) is recorded instead of answered with random bytes; HTTP requests go to the `http` handler |
| 8126 | `statsd-stats` | Etsy statsd management console `stats` block ending in `END\n\n`, with uptime and `last_*` deltas from the clock |
| 8333 | `bitcoin` | Sends nothing and hangs up, as bitcoind does with bytes that are not its network magic |
| 8581 | `homebridge-ui` | Homebridge Config UI X web UI (Node.js, its default port). Sends nothing but keeps the connection open, as Node's HTTP parser does when it skips a leading bare newline (the usual research-scanner probe) and waits for a request line; HTTP requests go to the `http` handler |
| 9333 | `litecoin` | Sends nothing and hangs up, as litecoind does with bytes that are not its network magic |
| 9530 | `xiongmai-9530` | Xiongmai macGuarder/dvrHelper backdoor port. `OpenTelnet:OpenOnce` gets `xiongmai-randnum`; anything else, including the client's challenge answer, is recorded without a reply and the connection stays open (a real device's failure string is not public) |
| 9998 | `uptime-agent` | Idera up.time agent. Sends nothing but keeps the connection open, as the agent does while it waits for the newline that ends a command; scanners send `sysinfo` with no terminator |
| 21379 | `opc-tunneller` | MatrikonOPC Tunneller default port. Sends nothing but keeps the connection open, so the client hello and its follow-up frames are recorded; the real server's reply framing is not public |
| 22556 | `dogecoin` | Sends nothing and hangs up, as dogecoind does with bytes that are not its network magic |
| 30005 | `port-30005` | No registered service, and the product behind it is unconfirmed. Sends nothing but keeps the connection open, as an HTTP-style listener does when it skips a leading bare newline (the usual research-scanner probe) and waits for a request; HTTP requests go to the `http` handler |
| 50070 | `hadoop-namenode` | Hadoop 2.x HDFS NameNode web UI (Jetty). Sends nothing but keeps the connection open, as Jetty does when it skips a leading bare newline (the usual research-scanner probe) and waits for a request line; HTTP requests (WebHDFS, `/jmx`) go to the `http` handler |
| 2628 | `dict` | See [Server-first banners](#server-first-banners) |
| 5038 | `asterisk-ami` | See [Server-first banners](#server-first-banners) |
| 61616 | `openwire-wireformat` | See [Server-first banners](#server-first-banners) |
| 62078 | `lockdownd` | Apple iOS lockdownd (nmap-services `iphone-sync`). Sends nothing and closes on bytes that are not a framed plist request it answers; `QueryType` gets `lockdownd-querytype` |

Silent responses (`mglndd`, `bracket-probe`, `dns-query-probe`, `tacacs` on 49, `ldap`, `bitcoin` on 8333, `litecoin` on 9333, `dogecoin` on 22556, `niagara-fox` on 1911) leave only the `read` frame, with no `write`. A Bitcoin, Litecoin or Dogecoin message that needs no answer (`verack`, `getaddr`, …) also leaves only its `read` frame, but the connection stays open for the next message, as does every message on 162 (`snmptrap`), 2404 (`iec104`), 9998 (`uptime-agent`), 21379 (`opc-tunneller`), 5555 (`adbd`), 7777 (`oracle-http-server`), 8581 (`homebridge-ui`), 988 (`port-988`), 989 (`ftps-data`), 4449 (`port-4449`), 8024 (`port-8024`), 8090 (`confluence`), 8092 (`port-8092`), 30005 (`port-30005`) and 50070 (`hadoop-namenode`), a KMP frame the meter does not answer (`kamstrup`) and a post-TLS `tls-probe` (CR/LF only). Clients that send nothing get no reply.

## TLS ClientHello

A read that starts with a TLS handshake record header keeps reading until the record's declared length has arrived (bounded by `max_tcp_payload`), so a ClientHello split over several TCP segments is one read frame holding the raw bytes of all of them. A complete ClientHello is tagged `tls-clienthello`. The handler then:

- finishes the handshake with the shared self-signed sensor certificate (`helpers.TerminateTLSFrom`): CN and SAN are a per-sensor host name (`tls.cert_name`, else generated once and kept in `<var-dir>/tls_cert_name`, e.g. `ip-172-31-7-42`, `vps-k3x9q2ab`), valid for ten years from a date 30–730 days back, with a 159-bit random serial, like a distribution snakeoil certificate and sets the event's `tls` object. The certificate is RSA. A client that cannot verify an RSA signature gets an ECDSA P-256 certificate with the same name instead of a `handshake_failure` alert: one whose `signature_algorithms` list only ECDSA/EdDSA schemes, or that offers no `ECDHE_RSA` suite crypto/tls enables (for example only 3DES) besides `ECDHE_ECDSA` ones. The choice ignores the client's SNI, which never matches the sensor certificates. The same applies to every rule with `tls: true`/`auto`;
- records a `write` frame with `status` `tls-handshake` for the server's handshake flight (also when the client hangs up mid-handshake or crypto/tls sends a fatal alert). If a handshake write fails, the frame is still recorded, with an `error` field (`reply over budget` for a `tcp_reply_limit` drop, otherwise `write failed`) and only the bytes that went out, and the event's `endReason` is `write_error`;
- hands the session to the `http` handler when the first decrypted message is an HTTP request (HTTPS scanners on ports without a `tls:` rule). The produced event is then an `http` event with the `tls` object, and there is no `tcp` event and no `tls-clienthello` frame;
- otherwise answers the next decrypted client message exactly like a plaintext first message (signature, then port response, then random bytes), except a lone CR/LF probe (`\n`, `\r\n`, …) is tagged `tls-probe` and gets no reply, as a real HTTPS server waiting for a request line would;
- sends a server-first port banner inside the tunnel right after the handshake.

Frames after the handshake hold plaintext. A client that hangs up during or right after the handshake leaves the `tls-clienthello` read and the `tls-handshake` write (no top-level `tls` object when the handshake never completed).

### Fingerprint fields

A `tls-clienthello` read, and a `tls-alert` read that still parses, carries the hello's fingerprint. A truncated or malformed record has none of these fields.

| Field | Meaning |
| --- | --- |
| `tls_version` | Highest offered version |
| `cipher_suites`, `extensions`, `groups` | Decimal code points in wire order, GREASE kept |
| `sni`, `alpn` | Present only when sent |
| `ja3` | JA3 MD5 |
| `ja3n` | JA3 MD5 with extensions sorted (stable for clients that shuffle extension order, like Chrome) |
| `ja4` | FoxIO JA4 string |
| `ja4_r` | Raw JA4: sorted cipher and extension lists, signature algorithms in clear |

Parsing uses `helpers.ParseClientHello`, a lenient parser that reassembles a hello split over several records. It still fingerprints hellos crypto/tls rejects, such as duplicate extensions or an SNI with a trailing dot. Such a hello is tagged `tls-clienthello`; crypto/tls then fails the handshake with a `decode_error` alert, and the `tls-handshake` write holds that alert flight.

## Server-first banners

- **110 (`pop3`), 5900 (`rfb`), 4222 (`nats-info`):** banner sent on connect, before any read. The 4222 greeting is a nats-server 2.10.22 `INFO {...}\r\n` line with a `server_id` that is random per sensor run and a `client_id` that counts up per connection. 61616 (`openwire-wireformat`) gets an ActiveMQ OpenWire `WireFormatInfo` (version 12, broker defaults, `ProviderVersion` `5.18.2`, the last release before the CVE-2023-46604 fix), which nmap `-sV` reports as `ActiveMQ OpenWire transport 5.18.2`. 5038 (`asterisk-ami`) gets the Asterisk Manager Interface greeting `Asterisk Call Manager/7.0.3\r\n` (Asterisk 18; nmap `-sV`: `Asterisk Call Manager 7.0.3`). 2628 (`dict`) gets a dictd 1.12.1 greeting `220 ubuntu dictd 1.12.1/rf on Linux 5.15.0-91-generic <auth.mime> <pid.0.time@ubuntu>\r\n` (nmap `-sV`: `dictd 1.12.1/rf`). Spicy rerouting does not peek on these ports. 22 / 2222 (`ssh`) get the SSH banner the same way only without the `ssh` rule; the default rules send them to the [`ssh`](ssh.md) handler.
- **4444 (`cmd-shell`, a Windows Server 2003 `cmd.exe` prompt):** waits 2s for the client first.
  - A silent client gets the prompt as `decoded[0]` (a `write`).
  - A client that speaks first is routed by its bytes as on any catch-all port (HTTP to `http`), and otherwise gets the prompt as the reply.
- **4321 (`rwhois`, the RWhois greeting `%rwhois V-1.5:003fff:00 … (by Network Solutions, Inc. V-1.5.9.6)\r\n` that nmap `-sV` reports as `rwhois`):** waits 2s for the client first, like 4444. A client that speaks first (a scanner sends `TST`-prefixed frames here and to 4444) gets the greeting once as the reply, and its next message ends the session.
- **5938 (`teamviewer-identify`, a TeamViewer `CMD_IDENTIFY` that nmap `-sV` reports as `TeamViewer`):** waits 2s for the client first, like 4444. Bytes 5–8 are random per connection. A `CMD_PING` (Shodan) is answered with `teamviewer-pingok` whether or not the greeting was sent. Other client bytes get `CMD_IDENTIFY` once, and the next message ends the session.

After a greeting, the client's messages get random bytes unless a payload signature matches (no shell is emulated).

On 4222, the client's first message after the NATS `INFO` greeting is tagged `command` `nats-info`. It gets `-ERR 'Unknown Protocol Operation'\r\n` and the connection closes (`nats-err`) when it does not start with a NATS operation (scanners such as BinaryEdge send a bare `\r\n\r\n`). It gets `PONG\r\n` (`nats-pong`) when it holds a `PING` line, and otherwise no reply (`nats`: `CONNECT`, `SUB`, `PUB` with verbose off). Later messages get random bytes.

On 61616, the client's first message after the `WireFormatInfo` is tagged `command` `openwire-wireformat`. It gets no reply and the connection closes (`openwire`), as the broker drops the transport after a frame it cannot unmarshal (a research scanner's bare newline, the CVE-2023-46604 `ExceptionResponse` frame), so the bytes are recorded instead of answered with random data.

On 5038, every client message after the AMI greeting is tagged `command` `asterisk-ami` and answered like an unauthenticated manager session. Each complete message (lines ended by a blank line, so every bare `\r\n` is one message) gets one reply, with the client's `ActionID` echoed: no `Action` → `Missing action in request` (`ami-error`; scanners' `\r\n\r\n` gets two), an action other than `Login`/`Logoff`/`Challenge` → `Permission denied` (`ami-error`), `Challenge` with `AuthType: MD5` → a random challenge (`ami-challenge`), `Login` → `Authentication failed` and close (`ami-auth-failed`, with `Username` and `Secret` recorded as `username`/`password` on the read), `Logoff` → `Goodbye` and close (`ami-goodbye`). A read without a complete message gets no reply (`ami`).

On 2628, every client message after the DICT greeting is tagged `command` `dict`. Each complete line gets one reply: `CLIENT` → `250 ok` (`dict-ok`), `QUIT` → `221 bye […]` and close (`dict-bye`), anything else, including an empty line, → `500 unknown command` (`dict-unknown`; scanners' `\r\n\r\n` gets two). A read without a complete line gets no reply (`dict`). Before Nov 2026 tcp/2628 got `random` (`\r\n\r\n` probe, `run-1794504358-1.jsonl` event 2).

On 5900, a valid RFB ProtocolVersion reply is tagged `command` `rfb` and answered with the security handshake instead of random bytes (`status` `rfb-security`: `02 02 01` for 3.7/3.8, `00 00 00 02` for 3.3). The `rfb` handler (routed by default) takes the session further.

## RDP

RDP X.224 Connection Requests (any cookie length) never reach this handler: the catch-all routes them to `rdp` on any port.

Older sensors routed only 43-byte CRs, and only with Spicy enabled. Other off-port CRs got `random` writes, which is a handler artifact.

## Firebird

A Firebird `op_connect` (`00000001`, an attach/create/service-attach operation, connect version 2 or 3) never reaches this handler: the catch-all routes it to [`firebird`](firebird.md) on any port, and tcp/3050 has a `firebird` rule. Older sensors answered it with `random`, which is a handler artifact.

## SPICE

A SPICE link message (`REDQ` magic) never reaches this handler: the catch-all routes it to [`spice`](spice.md) on any port except 5900, where it sends the RFB banner first. The `rfb` rule on 5900-5910 hands SPICE clients to `spice` too. Older sensors answered it with `random`, which is a handler artifact.

## Redis

A RESP multibulk request (`*N\r\n$`, as sent by redis-cli, client libraries and nmap) never reaches this handler: the catch-all routes it to [`redis`](redis.md) on any port, and tcp/6379 has a `redis` rule. Inline commands (`INFO\r\n`) stay here off-port, since they cannot be told apart from other text consoles. Older sensors answered RESP with `random`, which is a handler artifact.

## ADB

An ADB transport `CNXN` (`434e584e`) never reaches this handler: the catch-all routes it to `adb` on any port. Older sensors answered off-port `CNXN` with `random`, which is a handler artifact.
