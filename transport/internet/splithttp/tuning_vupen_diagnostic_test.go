package splithttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/http2"
)

func TestWakeDiagnosticIsolatedPool(t *testing.T) {
	ss := &internet.MemoryStreamConfig{ProtocolName: "splithttp", ProtocolSettings: &Config{Path: "/x"}}
	dest := xnet.TCPDestination(xnet.LocalHostIP, 443)
	live, _ := getHTTPClient(t.Context(), dest, ss)
	defer internet.VupenReleaseStreamSettings(ss)
	beforeM, beforeC := VupenDialerPoolSize()
	ctx, d := VupenDiagnosticContext(t.Context(), true)
	fresh, mux := getHTTPClient(ctx, dest, ss)
	again, _ := getHTTPClient(ctx, dest, ss)
	if fresh == live || again != fresh || mux != nil {
		t.Fatal("fresh must be private to experiment")
	}
	if m, c := VupenDialerPoolSize(); m != beforeM || c != beforeC {
		t.Fatal("fresh mutated global pool")
	}
	d.Close()
	if !fresh.IsClosed() || live.IsClosed() {
		t.Fatal("close must affect only private transport")
	}
	current, _ := getHTTPClient(t.Context(), dest, ss)
	if current != live {
		t.Fatal("live pool was replaced")
	}
}

func TestWakeDiagnosticActualHTTP2Reuse(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("expected HTTP/2")
		}
		_, _ = io.WriteString(w, "ok")
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	transport := &http2.Transport{TLSClientConfig: s.Client().Transport.(*http.Transport).TLSClientConfig}
	defer transport.CloseIdleConnections()
	c := &DefaultDialerClient{client: &http.Client{Transport: transport}, transportConfig: &Config{}, httpVersion: "2"}
	ctx, d := VupenDiagnosticContext(t.Context(), false)
	d.SetPairSalt("pair")
	for range 2 {
		r, _, _, err := c.OpenStream(ctx, s.URL, "", nil, false)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil || string(b) != "ok" {
			t.Fatalf("body=%q err=%v", b, err)
		}
	}
	var conns []VupenDiagnosticEvent
	for _, e := range d.Events() {
		if e.Event == "xhttp_got_conn" {
			conns = append(conns, e)
		}
	}
	if len(conns) != 2 || conns[0].Reused || !conns[1].Reused || conns[0].Peer != conns[1].Peer {
		t.Fatalf("actual reuse not distinguished: %+v", conns)
	}
	for _, e := range conns {
		if strings.Contains(e.Peer, "127.") || len(e.Peer) != 16 {
			t.Fatal("peer must be a pair-scoped alias")
		}
	}
	d.Close()
	if c.IsClosed() {
		t.Fatal("current-pool scope must not close live client")
	}
}

func TestWakeDiagnosticCancellationAndBound(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &DefaultDialerClient{}
	if diagnosticHTTPContext(ctx, c).Err() != nil {
		t.Fatal("normal stream cancellation semantics changed")
	}
	ctx, d := VupenDiagnosticContext(ctx, false)
	if diagnosticHTTPContext(ctx, c).Err() != context.Canceled {
		t.Fatal("diagnostic must retain cancellation")
	}
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() { d.record(VupenDiagnosticEvent{Event: "bounded"}); _ = d.Events() })
	}
	wg.Wait()
	if len(d.Events()) != 48 {
		t.Fatal("trace must be bounded")
	}
}
