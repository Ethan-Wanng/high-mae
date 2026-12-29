//go:build wing_headless

package webui

import (
	"io"
	"net/http"
)

func setWebUISecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), interest-cohort=()")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
}

func serveHTML(w http.ResponseWriter, r *http.Request) {
	setWebUISecurityHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, "wing-core headless API")
}

func serveHealth(w http.ResponseWriter, r *http.Request) {
	setWebUISecurityHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func renderIndexHTML() string {
	return ""
}

func serveCSS(w http.ResponseWriter, r *http.Request)      { http.NotFound(w, r) }
func serveJS(w http.ResponseWriter, r *http.Request)       { http.NotFound(w, r) }
func serveLogoMark(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }
func servePNGBytes(w http.ResponseWriter, r *http.Request, _ []byte) {
	http.NotFound(w, r)
}

var (
	logoMarkAppPNG         []byte
	logoMarkDirectDarkPNG  []byte
	logoMarkDirectLightPNG []byte
	logoMarkProxyPNG       []byte
	logoMarkTunPNG         []byte
	logoMarkProxyTunPNG    []byte
)
