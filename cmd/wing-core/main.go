//go:build wing_headless

package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"sync/atomic"
	"syscall"
	"time"

	"wing/pkg/common"
	"wing/pkg/proxy"
	"wing/pkg/routing"
	"wing/pkg/stats"
	"wing/pkg/storage"
	"wing/pkg/sub"
	"wing/pkg/utils"
	"wing/pkg/webui"
)

func init() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(110 << 20)
	}
	debug.SetGCPercent(25)
}

func main() {
	defer utils.RecoverPanic("wing-core main")

	addr := flag.String("addr", "127.0.0.1:10809", "local API listen address")
	flag.Parse()

	if err := storage.Init(); err != nil {
		fmt.Fprintf(os.Stderr, "wing-core storage init failed: %v\n", err)
		os.Exit(1)
	}

	proxy.LoadSystemConfig()
	if err := webui.EnsureStartupState(); err != nil {
		fmt.Fprintf(os.Stderr, "wing-core startup state warning: %v\n", err)
	}
	routing.LoadUserRules()
	proxy.LoadDNSConfig()

	webui.SetListenAddr(*addr)

	utils.SafeGo("net speed monitor", func() { stats.StartNetSpeedMonitor(nil) })
	utils.SafeGo("local dns server", proxy.StartLocalDNS)
	utils.SafeGo("web ui api server", webui.StartWebUI)
	utils.SafeGo("local http proxy", proxy.StartAnyTLSHttpServer)
	sub.StartAutoUpdateSubscriptions()

	if restoreResult, err := proxy.RestoreLastNetworkMode(); err != nil {
		fmt.Fprintf(os.Stderr, "wing-core restore mode warning: %v\n", err)
	} else if restoreResult.HadStored && restoreResult.TunDisabledForPrivilege {
		fmt.Fprintln(os.Stderr, "wing-core: previous TUN mode disabled (not elevated)")
	}

	// Trim idle Go heap pages back to OS periodically when no active connections exist.
	stopTrim := make(chan struct{})
	utils.SafeGo("idle memory trim", func() {
		ticker := time.NewTicker(3 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if atomic.LoadInt32(&stats.ActiveConnections) == 0 {
					debug.FreeOSMemory()
				}
			case <-stopTrim:
				return
			}
		}
	})

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case <-sigCh:
	case <-webui.HeadlessShutdownCh:
	}

	close(stopTrim)
	cleanupCore()
}

func cleanupCore() {
	defer utils.RecoverPanic("wing-core cleanup")

	if err := proxy.SaveShutdownNetworkMode(); err != nil {
		fmt.Fprintf(os.Stderr, "wing-core save shutdown mode warning: %v\n", err)
	}
	_ = utils.SetSystemProxy(false)
	if common.IsSystemDNSHijacked {
		utils.SetSystemDNS(false, "")
		common.IsSystemDNSHijacked = false
	}
	if common.GetTunModeOn() {
		proxy.StopTun()
		common.SetTunModeOn(false)
	}
	common.SetSystemProxyOn(false)
	proxy.ClearWarmPool()
	stats.SyncTrafficSession(false, false)
	_ = storage.Close()
}
