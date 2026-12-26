# Adding a protocol

End-to-end source changes to add a new protocol path. Start with a Go handler. Add a Spicy parser only when byte-level field extraction is useful and you're ready to wire that parser into live traffic.

## 1. Pick the shape

| Shape | Use when |
| --- | --- |
| Go handler only | Simple interaction, banner capture, response shaping, or payload logging. |
| Go handler + Spicy parser | You need structured parsing but Go still owns responses and producer events. |
| Spicy detection from generic TCP | You want catch-all TCP traffic classified before fallback handling. |

A `.spicy` file alone does nothing — a compiled parser must be called from Go or routed through handler logic.

## 2. Add a TCP handler

Create `protocols/tcp/example.go`:

```go
package tcp

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"

	"github.com/mushorg/glutton/connection"
	"github.com/mushorg/glutton/producer"
	"github.com/mushorg/glutton/protocols/helpers"
	"github.com/mushorg/glutton/protocols/interfaces"
)

const (
	exampleMaxLine   = 1024
	exampleMaxFrames = 100
)

type parsedExample struct {
	Direction string `json:"direction,omitempty"`
	Command   string `json:"command,omitempty"`
	Payload   []byte `json:"payload,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type exampleServer struct {
	events []parsedExample
	conn   net.Conn
	reader *bufio.Reader
}

// read records one line, or the start of a line that exceeds the cap.
func (s *exampleServer) read() error {
	line, err := s.reader.ReadSlice('\n')
	if len(line) == 0 {
		return err
	}
	frame := parsedExample{
		Direction: "read",
		Payload:   append([]byte(nil), line...), // the reader reuses its buffer
		Truncated: errors.Is(err, bufio.ErrBufferFull),
	}
	if fields := strings.Fields(string(line)); len(fields) > 0 {
		frame.Command = strings.ToUpper(fields[0])
	}
	s.events = append(s.events, frame)
	return err
}

func (s *exampleServer) write(data []byte) error {
	if _, err := s.conn.Write(data); err != nil {
		return err
	}
	s.events = append(s.events, parsedExample{Direction: "write", Payload: data})
	return nil
}

// HandleExample answers every line with OK and produces one event per connection.
func HandleExample(ctx context.Context, conn net.Conn, md connection.Metadata, logger interfaces.Logger, h interfaces.Honeypot) error {
	server := &exampleServer{conn: conn, reader: bufio.NewReaderSize(conn, exampleMaxLine)}
	endReason := connection.EndHandlerClose
	defer func() {
		md.EndReason = endReason
		if err := h.ProduceTCP("example", conn, md, helpers.FirstOrEmpty[parsedExample](server.events).Payload, server.events); err != nil {
			logger.Error("Failed to produce message", slog.String("protocol", "example"), producer.ErrAttr(err))
		}
		if err := conn.Close(); err != nil {
			logger.Debug("Failed to close connection", slog.String("protocol", "example"), producer.ErrAttr(err))
		}
	}()

	for len(server.events) < exampleMaxFrames {
		if err := h.UpdateConnectionTimeout(ctx, conn); err != nil {
			logger.Debug("Failed to set connection timeout", slog.String("protocol", "example"), producer.ErrAttr(err))
			endReason = connection.EndTimeout
			return nil
		}
		if err := server.read(); err != nil {
			logger.Debug("Failed to read data", slog.String("protocol", "example"), producer.ErrAttr(err))
			endReason = connection.EndReasonFromRead(err)
			return nil
		}
		if err := server.write([]byte("OK\r\n")); err != nil {
			endReason = connection.EndWriteError
			return err
		}
	}
	endReason = connection.EndMaxFrames
	return nil
}
```

The handler emits a single event when the connection ends, so everything it reads and writes is collected first. [AGENTS.md](https://github.com/mushorg/glutton/blob/main/AGENTS.md) explains the rules behind this shape, and [protocols/AGENTS.md](https://github.com/mushorg/glutton/blob/main/protocols/AGENTS.md) lists an in-tree handler to copy from for each kind of protocol.

For array-of-frames handlers, JSON field names should match the shared contract in `AGENTS.md` and `docs/logging.md` (document the decoded shape in `docs/protocols/<name>.md` and link it from the handler table in `docs/logging.md`): `direction`, `payload`, plus `command` / `path` / `status` / `truncated` when those facts are already parsed. Do not add a shared Go frame type.

## 3. Register the handler

In `protocols/protocols.go`, add to the map in `MapTCPProtocolHandlers(...)`:

```go
"example": bindTCP(tcp.HandleExample, log, h),
```

UDP handlers register through `MapUDPProtocolHandlers(...)` instead.

## 4. Add a rule

In `config/rules.yaml`:

```yaml
rules:
  - match: tcp dst port 9999
    type: conn_handler
    target: example
```

Place specific rules before broad catch-alls like `match: tcp`.

## 5. Add tests

- registration assertion in `protocols/protocols_test.go`
- handler behavior tests beside the handler
- malformed input / short read coverage
- producer call coverage when the handler emits decoded data

Use the mock honeypot in `protocols/mocks/` for producer assertions.

## 6. Optional: add a Spicy parser

Add a grammar under `protocols/spicy/parsers/`. Existing examples: `http.spicy`, `tcp.spicy`.

```bash
export PATH=/opt/spicy/bin:$PATH
make spicy
```

The Spicy Makefile generates gitignored C++ and headers under `protocols/spicy/`. Parser registration happens at runtime in `spicy.Initialize(...)`: names like `HTTP::Request` are split on `::`, lowercased by module name, and registered as parser key `http`.

Call from Go:

```go
parsed, err := spicy.Parse("example", payload)
if err != nil {
	return err
}
```

Consume `parsed.Fields` in the handler. Do not move connection lifecycle, logging, producer calls, or fake responses into Spicy.

## 7. Optional: detect from the catch-all path

The generic `tcp` and `udp` targets check the first client bytes against a table of detectors and hand matching traffic to the dedicated handler. To add a detector:

1. write a strict `LooksLike...` function in the protocol's sub-package that checks the framing, not only the first byte
2. add an entry to `catchAllMatchers` in `protocols/protocols.go` (TCP) or `udpMatchers` in `protocols/udp/udp.go` (UDP)
3. add a routing test, and a negative test which proves that similar traffic still reaches the catch-all (see `protocols/catchall_dispatch_test.go`)

If several detectors match, one is picked at random and remembered for the source.

When Spicy is enabled, TCP traffic that no detector matches also goes through the `tcp` parser, which classifies HTTP and MongoDB payloads. To extend that instead, change `protocols/spicy/parsers/tcp.spicy`, run `make spicy`, and handle the new result in `catchAllTCP` in `protocols/protocols.go`.

Only do this for protocols that should be detected from catch-all traffic. If the protocol has a stable port, a dedicated rule is simpler.

## 8. Verify

```bash
export PATH=/opt/spicy/bin:$PATH
CC=clang-17 CXX=clang++-17 go test ./...
```

For faster iteration during development, scope to the package: `go test ./protocols/...`.
