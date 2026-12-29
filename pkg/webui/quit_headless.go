//go:build !android && wing_headless

package webui

import "sync"

var (
	headlessShutdownOnce sync.Once
	HeadlessShutdownCh   = make(chan struct{})
)

func quitApplication() {
	headlessShutdownOnce.Do(func() {
		close(HeadlessShutdownCh)
	})
}
