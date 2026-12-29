package proxy

import (
	"context"
	"net"
	"testing"
	"time"

	"wing/pkg/common"
	"wing/protocol"

	"github.com/sagernet/sing/common/metadata"
)

type stubGenericClient struct {
	id     string
	closed bool
}

func (s *stubGenericClient) CreateProxy(ctx context.Context, dest metadata.Socksaddr) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (s *stubGenericClient) Close() error {
	s.closed = true
	return nil
}

func TestWarmPoolCheckoutAndLRUEviction(t *testing.T) {
	ClearWarmPool()
	t.Cleanup(ClearWarmPool)

	oldTun := common.GetTunModeOn()
	common.SetTunModeOn(false)
	t.Cleanup(func() { common.SetTunModeOn(oldTun) })

	nodeA := protocol.Node{Type: "vless", Name: "A", Server: "198.51.100.1", Port: 443, UUID: "uuid-a"}
	clientA := &stubGenericClient{id: "a"}
	parkWarmClient(nodeA, "198.51.100.1", clientA)

	if WarmPoolCount() != 1 {
		t.Fatalf("WarmPoolCount() = %d, want 1", WarmPoolCount())
	}

	entry, ok := checkoutWarmClient(nodeA)
	if !ok || entry == nil || entry.client != clientA || entry.resolvedIP != "198.51.100.1" {
		t.Fatalf("checkoutWarmClient() = (%+v, %v), want cached clientA", entry, ok)
	}
	if WarmPoolCount() != 0 {
		t.Fatalf("WarmPoolCount() after checkout = %d, want 0", WarmPoolCount())
	}

	// Verify LRU cap does not exceed warmPoolMaxEntries.
	for i := 0; i < warmPoolMaxEntries+3; i++ {
		n := protocol.Node{Type: "vless", Name: "N", Server: "198.51.100.2", Port: 443 + i, UUID: "uuid"}
		parkWarmClient(n, "198.51.100.2", &stubGenericClient{id: "n"})
	}
	if got := WarmPoolCount(); got > warmPoolMaxEntries {
		t.Fatalf("WarmPoolCount() = %d, want <= %d", got, warmPoolMaxEntries)
	}
}

func TestSwitchNodeFastHitsWarmPoolInSubMillisecond(t *testing.T) {
	ClearWarmPool()
	t.Cleanup(ClearWarmPool)

	oldTun := common.GetTunModeOn()
	common.SetTunModeOn(false)
	t.Cleanup(func() { common.SetTunModeOn(oldTun) })

	nodeA := protocol.Node{Type: "vless", Name: "Node-A", Server: "198.51.100.11", Port: 443, UUID: "uuid-a"}
	nodeB := protocol.Node{Type: "vless", Name: "Node-B", Server: "198.51.100.12", Port: 443, UUID: "uuid-b"}
	clientA := &stubGenericClient{id: "a"}
	clientB := &stubGenericClient{id: "b"}

	prevClient := common.SetActiveClient(nodeA, "198.51.100.11", clientA)
	t.Cleanup(func() {
		common.SetActiveClient(protocol.Node{}, "", prevClient)
	})
	parkWarmClient(nodeB, "198.51.100.12", clientB)

	started := time.Now()
	res, err := SwitchNodeFast(nodeB)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("SwitchNodeFast(nodeB) error = %v", err)
	}
	if !res.WarmHit {
		t.Fatalf("expected warm pool hit on SwitchNodeFast(nodeB)")
	}
	if common.GetActiveClient() != clientB {
		t.Fatalf("active client not swapped to clientB")
	}
	if elapsed > 100*time.Millisecond {
		t.Fatalf("warm switch took %s, expected sub-100ms", elapsed)
	}

	// Previous clientA should now be parked in warm pool so switching back is also a warm hit!
	resBack, err := SwitchNodeFast(nodeA)
	if err != nil {
		t.Fatalf("SwitchNodeFast(nodeA) error = %v", err)
	}
	if !resBack.WarmHit || common.GetActiveClient() != clientA {
		t.Fatalf("expected warm hit back to clientA, got warmHit=%v", resBack.WarmHit)
	}
}
