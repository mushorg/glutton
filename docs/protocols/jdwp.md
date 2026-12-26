# `jdwp` decoded data

Transport: TCP. Shared encodings and frame fields are described in [Logging and producers](../logging.md#decoded-data).

**`decoded`:** Array of per-direction frames: `direction`, `command`, `status`, `id`, `payload`, `truncated`

Java Debug Wire Protocol (tcp/5000, the default address of a JVM started with a debug agent). The connection starts with the 14-byte `JDWP-Handshake`, which the honeypot echoes. Each packet the client sends after it is recorded as a `read` frame with its packet `id` and a `command`: `version` for VirtualMachine/Version, `cmd-<set>-<cmd>` for any other command. The honeypot answers `version` with the protocol description and the name and version of a Java 21 virtual machine, which is the first exchange of every JDWP scanner and exploit. Every other command is answered with a `NOT_IMPLEMENTED` error reply that carries the same `id`. Each answer is a `write` frame with `status` `version` or `not-implemented`. Up to 8 commands are answered per connection (`endReason` `max_frames` after that). Anything other than the handshake, a packet whose declared length is below 11 or above 8192, or a packet cut short by the end of the stream (`truncated`) is recorded without a `command` and the connection closes with no reply.
