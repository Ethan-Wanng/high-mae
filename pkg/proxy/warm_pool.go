package proxy

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"wing/pkg/common"
	"wing/pkg/utils"
	"wing/protocol"
)

const (
	warmPoolMaxEntries = 8
	warmPoolIdleTTL    = 10 * time.Minute
	maxPrewarmBatch    = 3
)

type warmClientEntry struct {
	key        string
	node       protocol.Node
	resolvedIP string
	client     common.GenericClient
	tunBound   bool
	createdAt  time.Time
	lastUsedAt time.Time
}

var (
	warmPoolMu       sync.Mutex
	warmPoolEntries  = make(map[string]*warmClientEntry)
	warmPoolOrder    []string // MRU at front, LRU at back
	warmPoolInflight = make(map[string]struct{})
)

// nodeWarmKey computes a stable configuration fingerprint for a node so
// warm outbounds can be reused safely across rapid node switches.
func nodeWarmKey(node protocol.Node) string {
	var b strings.Builder
	b.Grow(160)
	b.WriteString(strings.ToLower(strings.TrimSpace(node.Type)))
	b.WriteByte('|')
	b.WriteString(strings.TrimSpace(node.Server))
	b.WriteByte('|')
	fmt.Fprintf(&b, "%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%t|%t|%t|%s|%s|%s|%s|%s|%s|%s|%s|%t|%s",
		node.Port,
		node.PortRange,
		node.Ports,
		node.MPort,
		node.UUID,
		node.Username,
		node.Password,
		node.Method,
		node.Cipher,
		firstNonEmptyProxy(node.SNI, node.ServerName),
		node.TLS || node.Tls,
		node.SkipCertVerify,
		node.DisableSNI,
		node.Flow,
		node.Network,
		firstNonEmptyProxy(node.WSOpts.Path, node.WSPath),
		node.Obfs,
		node.ObfsPassword,
		node.Transport,
		node.ClientFingerprint,
		node.CongestionControl,
		node.QUIC,
		node.QUICCongestion,
	)
	if node.RealityOpts != nil {
		b.WriteByte('|')
		b.WriteString(node.RealityOpts.PublicKey)
		b.WriteByte('|')
		b.WriteString(node.RealityOpts.ShortID)
	}
	return b.String()
}

func firstNonEmptyProxy(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func removeOrderKeyLocked(key string) {
	for i, k := range warmPoolOrder {
		if k == key {
			warmPoolOrder = append(warmPoolOrder[:i], warmPoolOrder[i+1:]...)
			return
		}
	}
}

func checkoutWarmClient(node protocol.Node) (*warmClientEntry, bool) {
	key := nodeWarmKey(node)
	tunOn := common.GetTunModeOn()
	now := time.Now()

	warmPoolMu.Lock()
	entry, ok := warmPoolEntries[key]
	if !ok {
		warmPoolMu.Unlock()
		return nil, false
	}
	delete(warmPoolEntries, key)
	removeOrderKeyLocked(key)
	warmPoolMu.Unlock()

	if entry == nil || entry.client == nil {
		return nil, false
	}
	if entry.tunBound != tunOn || now.Sub(entry.lastUsedAt) > warmPoolIdleTTL {
		asyncCloseClient("expired warm client "+entry.node.Name, entry.client)
		return nil, false
	}
	entry.lastUsedAt = now
	return entry, true
}

func parkWarmClient(node protocol.Node, resolvedIP string, client common.GenericClient) {
	if client == nil || strings.TrimSpace(node.Type) == "" || strings.TrimSpace(node.Server) == "" {
		if client != nil {
			asyncCloseClient("unkeyed client", client)
		}
		return
	}

	key := nodeWarmKey(node)
	now := time.Now()
	entry := &warmClientEntry{
		key:        key,
		node:       node,
		resolvedIP: resolvedIP,
		client:     client,
		tunBound:   common.GetTunModeOn(),
		createdAt:  now,
		lastUsedAt: now,
	}

	var evicted []common.GenericClient

	warmPoolMu.Lock()
	if prev, exists := warmPoolEntries[key]; exists {
		if prev != nil && prev.client != nil && prev.client != client {
			evicted = append(evicted, prev.client)
		}
		removeOrderKeyLocked(key)
	}
	warmPoolEntries[key] = entry
	warmPoolOrder = append([]string{key}, warmPoolOrder...)

	// Prune expired entries and enforce LRU cap.
	kept := warmPoolOrder[:0]
	for _, k := range warmPoolOrder {
		e := warmPoolEntries[k]
		if e == nil {
			continue
		}
		if len(kept) >= warmPoolMaxEntries || now.Sub(e.lastUsedAt) > warmPoolIdleTTL {
			delete(warmPoolEntries, k)
			if e.client != nil {
				evicted = append(evicted, e.client)
			}
			continue
		}
		kept = append(kept, k)
	}
	warmPoolOrder = kept
	warmPoolMu.Unlock()

	for _, c := range evicted {
		asyncCloseClient("evicted warm client", c)
	}
}

func ClearWarmPool() {
	warmPoolMu.Lock()
	toClose := make([]common.GenericClient, 0, len(warmPoolEntries))
	for _, e := range warmPoolEntries {
		if e != nil && e.client != nil {
			toClose = append(toClose, e.client)
		}
	}
	clear(warmPoolEntries)
	warmPoolOrder = nil
	warmPoolMu.Unlock()

	for _, c := range toClose {
		asyncCloseClient("cleared warm client", c)
	}
}

func WarmPoolCount() int {
	warmPoolMu.Lock()
	defer warmPoolMu.Unlock()
	return len(warmPoolEntries)
}

func asyncCloseClient(name string, client common.GenericClient) {
	if client == nil {
		return
	}
	utils.SafeGo("async close "+name, func() {
		if err := closeGenericClient(name, client); err != nil {
			log.Printf("异步关闭 %s 失败: %v", name, err)
		}
	})
}

// PrewarmNode initializes a node's outbound in the background and parks it in
// the warm LRU pool so subsequent SwitchNode calls complete in < 1ms.
func PrewarmNode(node protocol.Node) {
	if strings.TrimSpace(node.Type) == "" || strings.TrimSpace(node.Server) == "" {
		return
	}
	// Never eagerly warm Naive nodes unless Cronet is already ready.
	if node.Type == "naive" {
		return
	}

	key := nodeWarmKey(node)
	activeNode, _ := common.ActiveNodeSnapshot()
	if nodeWarmKey(activeNode) == key && common.GetActiveClient() != nil {
		return
	}

	warmPoolMu.Lock()
	if _, exists := warmPoolEntries[key]; exists {
		warmPoolMu.Unlock()
		return
	}
	if _, busy := warmPoolInflight[key]; busy {
		warmPoolMu.Unlock()
		return
	}
	warmPoolInflight[key] = struct{}{}
	warmPoolMu.Unlock()

	utils.SafeGo("prewarm node "+node.Name, func() {
		defer func() {
			warmPoolMu.Lock()
			delete(warmPoolInflight, key)
			warmPoolMu.Unlock()
		}()

		resolvedIP := ResolveNodeServerFast(node)
		client, err := CreateNodeClientWithResolvedIP(node, resolvedIP)
		if err != nil {
			return
		}
		// Skip parking if this node became active while we were warming it.
		curActive, _ := common.ActiveNodeSnapshot()
		if nodeWarmKey(curActive) == key && common.GetActiveClient() != nil {
			asyncCloseClient("redundant prewarm "+node.Name, client)
			return
		}
		parkWarmClient(node, resolvedIP, client)
	})
}

// PrewarmNodes pre-warms up to limit candidate nodes in the background.
func PrewarmNodes(nodes []protocol.Node, limit int) {
	if limit <= 0 || limit > maxPrewarmBatch {
		limit = maxPrewarmBatch
	}
	count := 0
	for _, node := range nodes {
		if count >= limit {
			break
		}
		if strings.TrimSpace(node.Server) == "" || node.Type == "naive" {
			continue
		}
		PrewarmNode(node)
		count++
	}
}
