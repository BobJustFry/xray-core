package splithttp

// Explicit same-node diagnostic only. Normal requests have no diagnostic context.
// The fresh arm owns an isolated client map; it never resets the live XMUX pool.
import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type vupenDiagnosticKey struct{}

type VupenDiagnosticEvent struct {
	Ms     int64  `json:"ms"`
	Event  string `json:"event"`
	Client uint64 `json:"client,omitempty"`
	HTTP   string `json:"http,omitempty"`
	Reused bool   `json:"reused,omitempty"`
	IdleMs int64  `json:"idleMs,omitempty"`
	Peer   string `json:"peer,omitempty"`
}

type VupenDiagnostic struct {
	mu      sync.Mutex
	start   time.Time
	fresh   bool
	closed  bool
	clients map[dialerConf]*DefaultDialerClient
	events  []VupenDiagnosticEvent
	salt    string
}

var vupenDiagnosticClientSeq atomic.Uint64

func VupenDiagnosticContext(ctx context.Context, fresh bool) (context.Context, *VupenDiagnostic) {
	d := &VupenDiagnostic{start: time.Now(), fresh: fresh, clients: map[dialerConf]*DefaultDialerClient{}}
	return context.WithValue(ctx, vupenDiagnosticKey{}, d), d
}

// Peer aliases are meaningful within one pair only; never export actual addresses.
func (d *VupenDiagnostic) SetPairSalt(s string) { d.salt = s }

// This experiment supports HTTP/2 XHTTP only, including a separate H2 download.
func VupenDiagnosticSupported(ss *internet.MemoryStreamConfig) bool {
	if ss == nil || decideHTTPVersion(tls.ConfigFromStreamSettings(ss), reality.ConfigFromStreamSettings(ss)) != "2" {
		return false
	}
	c, ok := ss.ProtocolSettings.(*Config)
	if !ok {
		return false
	}
	if c.DownloadSettings != nil {
		d, err := internet.ToMemoryStreamConfig(c.DownloadSettings)
		return err == nil && VupenDiagnosticSupported(d)
	}
	return true
}

func diagnosticFrom(ctx context.Context) *VupenDiagnostic {
	d, _ := ctx.Value(vupenDiagnosticKey{}).(*VupenDiagnostic)
	return d
}

func (d *VupenDiagnostic) record(e VupenDiagnosticEvent) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.events) < 48 {
		e.Ms = time.Since(d.start).Milliseconds()
		d.events = append(d.events, e)
	}
}

func (d *VupenDiagnostic) Events() []VupenDiagnosticEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]VupenDiagnosticEvent{}, d.events...)
}

func (d *VupenDiagnostic) isolated(dest net.Destination, ss *internet.MemoryStreamConfig) DialerClient {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := dialerConf{dest, ss}
	if c := d.clients[key]; c != nil {
		return c
	}
	c := createHTTPClient(dest, ss).(*DefaultDialerClient)
	if d.closed {
		c.vupenKill()
		c.closed.Store(true)
		return c
	}
	d.clients[key] = c
	return c
}

func (d *VupenDiagnostic) Close() {
	d.mu.Lock()
	d.closed = true
	clients := d.clients
	d.clients = nil
	d.mu.Unlock()
	for _, c := range clients {
		c.closed.Store(true)
		c.vupenKill()
		_ = c.Close()
		if t, ok := c.client.Transport.(interface{ CloseIdleConnections() }); ok {
			t.CloseIdleConnections()
		}
	}
}

// Unlike the normal long-lived stream, diagnostic HTTP requests keep cancellation
// and deadlines. Do not pass addresses, URLs or raw error text into the trace.
func diagnosticHTTPContext(ctx context.Context, c *DefaultDialerClient) context.Context {
	d := diagnosticFrom(ctx)
	if d == nil {
		return context.WithoutCancel(ctx)
	}
	id := c.vupenDiagnosticID.Load()
	if id == 0 {
		next := vupenDiagnosticClientSeq.Add(1)
		c.vupenDiagnosticID.CompareAndSwap(0, next)
		id = c.vupenDiagnosticID.Load()
	}
	d.record(VupenDiagnosticEvent{Event: "xhttp_request", Client: id, HTTP: c.httpVersion})
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) {
			peer := sha256.Sum256([]byte(d.salt + i.Conn.RemoteAddr().String()))
			d.record(VupenDiagnosticEvent{Event: "xhttp_got_conn", Client: id, HTTP: c.httpVersion, Reused: i.Reused, IdleMs: i.IdleTime.Milliseconds(), Peer: fmt.Sprintf("%x", peer[:8])})
		},
		GotFirstResponseByte: func() { d.record(VupenDiagnosticEvent{Event: "xhttp_response_byte", Client: id, HTTP: c.httpVersion}) },
	})
}
