# `rdp` decoded data

Transport: TCP. Shared encodings and frame fields are described in
[Logging and producers](../logging.md#decoded-data).

`decoded` is an array of per-direction frames, one event per TCP session.
Sessions are capped at 128 frames (`endReason` `max_frames`).

## Routing

- `tcp dst port 3389`.
- Any port, through the `tcp` catch-all, when the first bytes are a TPKT-framed
  X.224 Connection Request (any cookie length, with or without Spicy).
- Any port, through the catch-all, for a TLS-first NLA client that skips the
  Connection Request (ClientHello, then a CredSSP TSRequest with an NTLM
  Negotiate) on a port without an `rdp` rule. The catch-all terminates TLS and
  hands off to `rdp`. That event:
  - has `handlers` `["tcp", "tls", "rdp"]`;
  - carries the handshake only in the top-level `tls` object (no
    `TLSClientHello` / `TLSHandshake` frames), with the catch-all's certificate
    rather than the RDP one;
  - starts at `NTLMNegotiate`;
  - never accepts NLA, so `rdp.credentials` do not apply. The Authenticate still
    gets `STATUS_LOGON_FAILURE` and `netntlmv2`.

## Fields

| Field | Set on | Meaning |
| --- | --- | --- |
| `direction` | all | `read` (from attacker) or `write` (from honeypot). |
| `command` | all | Frame type, see [Commands](#commands). |
| `status` | some writes | Named outcome (`STATUS_LOGON_FAILURE`, `NLA_ACCEPTED`, `STATUS_VALID_CLIENT`, `ERRINFO_SERVER_DENIED_CONNECTION`). |
| `header` | X.224/TPKT frames | TPKT struct; `null`/absent on TLS and CredSSP frames. |
| `cookie` | `ConnectionRequest` | `mstshash` cookie. |
| `protocols` | `ConnectionRequest` / `ConnectionConfirm` | RDP_NEG protocol bitmask name. |
| `spnego` | CredSSP NTLM frames | `true` when the NTLM message was SPNEGO-wrapped. |
| `ntlm_domain` / `ntlm_user` / `ntlm_workstation` | `NTLMAuthenticate`, accepted `authInfo` | Decoded from the UTF-16LE Type 3 payload (domain and user also from TSPasswordCreds). |
| `ntlm_version` | `NTLMAuthenticate` | `NTLMv2`, `NTLMv1` or `anonymous`, from the NtChallengeResponse length. |
| `ntlm_server_challenge` | `NTLMAuthenticate` | Hex of the challenge the honeypot sent. |
| `nt_response_len` | `NTLMAuthenticate` | Length of the NtChallengeResponse. |
| `netntlmv2` | `NTLMAuthenticate` (NTLMv2) | Hashcat `-m 5600` string `user::domain:challenge:proof:blob`, set even when the logon fails. |
| `nla_accepted` | `NTLMAuthenticate` and its reply | A configured password verified the Type 3. |
| `nla_password` | accepted `authInfo` | Plaintext password from TSPasswordCreds. |
| `client_data` | `MCSConnectInitial` | GCC client data, see [MCS](#mcs-connect). |
| `channel_id` | MCS domain PDUs | MCS channel the PDU targets. |
| `client_info` | `ClientInfo` | TS_INFO_PACKET, see [Client Info](#client-info). |
| `payload` | all | Raw wire bytes. |
| `truncated` | all | A capture cap dropped trailing bytes. |
| `error` | `TLSHandshake` | Why the server flight could not be sent: `reply over budget` (the `tcp_reply_limit` guard dropped it) or `write failed`. The frame may then have no `payload`, and the session ends with `endReason` `write_error`. |

Client passwords (`nla_password`, `client_info.password`) are guessing attempts,
not secrets, so they are recorded in plaintext.

## Commands

| `command` | Direction | Meaning |
| --- | --- | --- |
| `ConnectionRequest` | read | X.224 Connection Request. |
| `ConnectionConfirm` | write | X.224 Connection Confirm. |
| `TLSClientHello` | read | All client handshake bytes (capped, `truncated` if cut). SNI/ALPN are in the event's `tls` field. |
| `TLSHandshake` | write | The server's handshake flight, or an `error` frame if it could not be sent. |
| `NTLMNegotiate` | read | CredSSP NTLM Type 1. |
| `NTLMChallenge` | write | CredSSP NTLM Type 2 reply. |
| `NTLMAuthenticate` | read | CredSSP NTLM Type 3. |
| `TSRequest` | both | CredSSP frame with no recognised NTLM type, or the honeypot's logon result. |
| `MCSConnectInitial` | read | MCS Connect Initial with GCC client data. |
| `MCSConnectResponse` | write | MCS Connect Response. |
| MCS domain PDUs | both | See [MCS domain sequence](#mcs-domain-sequence). |

## Protocol selection

The Confirm selects a single protocol: TLS if the client offered it, else
CredSSP, else standard RDP security. A typical TLS|CredSSP probe therefore skips
NLA, and any password arrives in [Client Info](#client-info).

## CredSSP / NLA

CredSSP/NLA (HYBRID) follows TLS. The server answers the Negotiate with a random
Challenge.

**SPNEGO.** CredSSP NTLM may be bare or SPNEGO-wrapped (Windows clients send a
GSS NegTokenInit, then a NegTokenResp for Authenticate). Both are unwrapped and
the frame gets `spnego: true`. When the Negotiate was wrapped, the Challenge is
wrapped in a NegTokenResp (accept-incomplete, NTLMSSP). Older sensors only
understood bare NTLM, so a SPNEGO client ended the session with a `TSRequest`
read and no reply.

**Challenge identity.** The TLS certificate CN and the NTLM Challenge identity
(computer name, workgroup) come from the sensor identity in `rdp.computer_name` /
`rdp.domain_name`, so scanners harvesting the Challenge see a consistent host.
The generated computer name is persisted in `<var-dir>/rdp_computer_name`,
making it unique per sensor and stable across restarts (override with
`rdp.computer_name`). The Challenge TargetInfo includes MsvAvNbDomainName,
MsvAvNbComputerName, MsvAvDnsDomainName, MsvAvDnsComputerName and
MsvAvTimestamp. A VERSION block is added when the client's Negotiate sets
NEGOTIATE_VERSION.

**Logon result.** After an `NTLMAuthenticate`:

- **Default (fail).** The honeypot fails the logon like Windows does: a write
  frame with `command` `TSRequest`, `status` `STATUS_LOGON_FAILURE`, carrying a
  CredSSP TSRequest with `errorCode` 0xC000006D. With neither
  `rdp.credentials` nor `rdp.guess_passwords` set (the default), this is the
  only outcome.
- **Accept.** If a password in `rdp.credentials` or `rdp.guess_passwords`
  verifies the Type 3 (any username), the write has `status` `NLA_ACCEPTED`
  and `nla_accepted` is set on it and on the Authenticate. The follow-up
  `authInfo` (TSPasswordCreds) is opened into `ntlm_user`, `ntlm_domain` and
  `nla_password`, and the session continues into the [MCS](#mcs-connect) /
  Client Info path. `guess_passwords` is capped at 64 entries and is tried
  after `rdp.credentials`.

An unknown password cannot be accepted: the CredSSP confirmation is sealed with
a key derived from that password. Clients that also offered TLS never reach
this step.

**Hashes.** NTLMv2 responses set `netntlmv2`. NTLMv1 and anonymous responses
stay in the raw `payload`, with the server challenge in the `NTLMChallenge`
write.

## MCS connect

Applies to TLS or standard RDP security without CredSSP (and to accepted NLA
sessions).

`MCSConnectInitial` reads carry `client_data`, parsed from the GCC `Duca` client
data blocks:

| Key | Meaning |
| --- | --- |
| `client_name` | Client computer name. |
| `client_name_ansi` | Set when the client wrote an ASCII name into the UTF-16 field (e.g. `FREERDP`); a tool fingerprint. |
| `client_build` | Client build number. |
| `desktop_width` / `desktop_height` | Requested desktop size. |
| `keyboard_layout` | LCID, e.g. 1033 = 0x409 en-US. |
| `high_color_depth` | Requested colour depth. |
| `encryption_methods` | CS_SECURITY bitmask. |
| `channels` | Static virtual channel names (`rdpdr`, `cliprdr`, `rdpsnd`, …). |

The `MCSConnectResponse` assigns each requested channel an ID from 1004 (I/O
channel 1003) and announces ENCRYPTION_LEVEL_NONE.

## MCS domain sequence

Several TPKT PDUs in one read are split, and a PDU split across reads is
reassembled (a partial PDU left at disconnect is stored with `truncated`).

| Read `command` | Write reply |
| --- | --- |
| `ErectDomainRequest` | none |
| `AttachUserRequest` | `AttachUserConfirm` (user channel 1007) |
| `ChannelJoinRequest` (`channel_id`) | `ChannelJoinConfirm` (`channel_id`) |
| `ClientInfo` (`channel_id` 1003, `client_info`) | `LicenseErrorAlert` (`status` `STATUS_VALID_CLIENT`), `SetErrorInfo` (`status` `ERRINFO_SERVER_DENIED_CONNECTION`), `DisconnectProviderUltimatum`; then the connection closes |
| `SecurityExchange` / `SendDataRequest` | none |
| `X224Data` (unknown MCS PDU) | none |

## Client Info

`client_info` is the Client Info PDU (TS_INFO_PACKET):

| Key | Meaning |
| --- | --- |
| `domain` / `username` | Logon domain and user. |
| `password` | Plaintext password guess. |
| `alternate_shell` / `working_dir` | Requested shell and working directory. |
| `client_address` / `client_dir` | From the extended info. |
| `tz_bias` | Client time zone bias in minutes (UTC = local + bias, e.g. -480 for UTC+8). |
| `tz_standard_name` / `tz_daylight_name` | Set only when the full 172-byte time zone block was sent. |
| `autologon` | Autologon flag. |
| `encrypted` | The client used standard RDP security encryption; nothing else is decoded, including the password. |

## Scanner labels

The event's `scanner` is set for known fleets:

| `scanner` | Recognised by |
| --- | --- |
| `rdp-nla-prober` | Payload hash of a known cookie-less NLA login fleet. |
| `rdp-async-cookie-fleet` | JA4 of the ClientHello; cookie `rdp-async`, TLS 1.2. |
| `rdp-tls-sweep` | JA4 of the ClientHello; cookie `test`/`hello`, TLS 1.3, then an NTLMSSP Negotiate, on many ports. |

## Not emulated

- Standard RDP security key exchange (RSA/RC4).
- Licensing beyond the valid-client shortcut.
- The capability exchange (Demand/Confirm Active), input events, and a desktop.
- NLA for any password not in `rdp.credentials` or `rdp.guess_passwords` (the
  session key is password-derived).

Even after NLA succeeds, the later Client Info path still denies the session
(`ERRINFO_SERVER_DENIED_CONNECTION`).
