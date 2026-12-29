package webui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"wing/pkg/common"
	"wing/pkg/proxy"
	"wing/pkg/stats"
	"wing/pkg/sub"
	"wing/pkg/utils"
	"wing/protocol"
)

type sseEvent struct {
	Type string
	Data []byte
}

type sseClient struct {
	ch chan sseEvent
}

var (
	sseMu           sync.Mutex
	sseClients      = make(map[*sseClient]struct{})
	sseTickerActive atomic.Bool
)

func init() {
	proxy.OnNodeSwitched = func(node protocol.Node, res proxy.SwitchResult) {
		BroadcastNodeSwitched(node, res)
		BroadcastStatus()
	}
}

func currentStatusPayload() map[string]interface{} {
	runtimeState := common.SnapshotRuntimeState()
	proxyState := runtimeState.SystemProxyOn
	proxyIsPending := proxyPending.Load()
	if proxyIsPending {
		proxyState = proxyPendingState.Load()
	}
	tunState := runtimeState.TunModeOn
	tunIsPending := tunPending.Load()
	if tunIsPending {
		tunState = tunPendingState.Load()
	}
	activeNode := runtimeState.ActiveNode
	activeNodeName := runtimeState.ActiveNodeName
	speedIn, speedOut := stats.GetCurrentSpeeds()
	return map[string]interface{}{
		"version":            common.AppVersion,
		"isAdmin":            utils.IsAdmin(),
		"proxy":              proxyState,
		"proxyPending":       proxyIsPending,
		"mode":               runtimeState.ProxyMode,
		"tun":                tunState,
		"tunnel":             tunState,
		"tunPending":         tunIsPending,
		"webrtc":             common.IsWebRTCPolicyOn,
		"speedIn":            speedIn,
		"speedOut":           speedOut,
		"connections":        atomic.LoadInt32(&stats.ActiveConnections),
		"activeNodeName":     activeNodeName,
		"activeNodeType":     activeNode.Type,
		"activeNodeGroup":    activeNode.Group,
		"activeNodeFileName": sub.CurrentConfigFile,
		"activeNodeSource":   activeNode.SourceFile,
		"warmPoolSize":       proxy.WarmPoolCount(),
	}
}

func broadcastSSE(eventType string, payload interface{}) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	evt := sseEvent{Type: eventType, Data: data}

	sseMu.Lock()
	for client := range sseClients {
		select {
		case client.ch <- evt:
		default:
			// Drop oldest queued message to keep fast live telemetry.
			select {
			case <-client.ch:
			default:
			}
			select {
			case client.ch <- evt:
			default:
			}
		}
	}
	sseMu.Unlock()
}

func BroadcastStatus() {
	broadcastSSE("status", currentStatusPayload())
}

func BroadcastNodeSwitched(node protocol.Node, res proxy.SwitchResult) {
	broadcastSSE("node_switched", map[string]interface{}{
		"name":       node.Name,
		"type":       node.Type,
		"group":      node.Group,
		"fileName":   sub.CurrentConfigFile,
		"elapsedMs":  res.ElapsedMs,
		"warmHit":    res.WarmHit,
		"resolvedIp": res.ResolvedIP,
	})
}

func BroadcastNodesChanged() {
	broadcastSSE("nodes_changed", map[string]interface{}{
		"ts": time.Now().UnixMilli(),
	})
}

func ensureSSETickerRunning() {
	if !sseTickerActive.CompareAndSwap(false, true) {
		return
	}
	utils.SafeGo("webui sse speed ticker", func() {
		defer sseTickerActive.Store(false)
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			sseMu.Lock()
			count := len(sseClients)
			sseMu.Unlock()
			if count == 0 {
				return
			}
			speedIn, speedOut := stats.GetCurrentSpeeds()
			broadcastSSE("speed", map[string]interface{}{
				"speedIn":     speedIn,
				"speedOut":    speedOut,
				"connections": atomic.LoadInt32(&stats.ActiveConnections),
				"totalIn":     atomic.LoadUint64(&common.GlobalProxyIn),
				"totalOut":    atomic.LoadUint64(&common.GlobalProxyOut),
			})
		}
	})
}

func eventsHandler(w http.ResponseWriter, r *http.Request) {
	setWebUISecurityHeaders(w)
	applyTrustedLocalCORS(w, r)

	// EventSource cannot attach custom headers, so allow either standard header auth
	// or explicit ?token=<apiRequestToken> from a trusted loopback origin.
	if !isTrustedLocalAPIRequest(r) {
		tokenParam := r.URL.Query().Get("token")
		if !isLoopbackRemoteAddr(r.RemoteAddr) || tokenParam == "" || tokenParam != apiRequestToken {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !isTrustedWebUIOrigin(origin) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	// Disable per-request write deadline for long-lived SSE streams.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	client := &sseClient{ch: make(chan sseEvent, 32)}
	sseMu.Lock()
	sseClients[client] = struct{}{}
	sseMu.Unlock()
	ensureSSETickerRunning()

	defer func() {
		sseMu.Lock()
		delete(sseClients, client)
		sseMu.Unlock()
	}()

	// Send initial status snapshot immediately on connect.
	if initData, err := json.Marshal(currentStatusPayload()); err == nil {
		fmt.Fprintf(w, "event: status\ndata: %s\n\n", initData)
		flusher.Flush()
	}

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case evt := <-client.ch:
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", evt.Type, evt.Data)
			flusher.Flush()
		case <-heartbeat.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
