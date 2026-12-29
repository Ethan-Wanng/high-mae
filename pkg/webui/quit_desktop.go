//go:build !android && !wing_headless

package webui

import "github.com/getlantern/systray"

func quitApplication() {
	systray.Quit()
}
