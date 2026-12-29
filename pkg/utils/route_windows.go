//go:build windows

package utils

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"syscall"
	"unsafe"
)

const (
	mibIPRouteTypeIndirect = 4
	mibIPProtoNetMgmt      = 3
	errorObjectAlreadyExists = 5010
)

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

var (
	iphlpapiDLL           = syscall.NewLazyDLL("iphlpapi.dll")
	procGetBestRoute      = iphlpapiDLL.NewProc("GetBestRoute")
	procCreateIPForward   = iphlpapiDLL.NewProc("CreateIpForwardEntry")
	procSetIPForward      = iphlpapiDLL.NewProc("SetIpForwardEntry")
	procDeleteIPForward   = iphlpapiDLL.NewProc("DeleteIpForwardEntry")
	procGetIPForwardTable = iphlpapiDLL.NewProc("GetIpForwardTable")
)

func ipv4ToNetUint32(ipStr string) (uint32, bool) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return 0, false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, false
	}
	// Windows IPv4 DWORDs in MIB_IPFORWARDROW are in network byte order (big-endian bytes in memory).
	return binary.LittleEndian.Uint32(ip4), true
}

func netUint32ToIPv4(val uint32) string {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], val)
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

// AddHostRoute adds a /32 IPv4 bypass route via the specified gateway using
// the Win32 IP Helper API (~0.2ms, zero subprocesses), falling back to route.exe.
func AddHostRoute(destIP, gateway string) error {
	dest, ok := ipv4ToNetUint32(destIP)
	if !ok {
		return fmt.Errorf("invalid IPv4 dest: %q", destIP)
	}
	gw, ok := ipv4ToNetUint32(gateway)
	if !ok {
		return fmt.Errorf("invalid IPv4 gateway: %q", gateway)
	}

	var best mibIPForwardRow
	ret, _, _ := procGetBestRoute.Call(uintptr(gw), 0, uintptr(unsafe.Pointer(&best)))
	if ret == 0 && best.ForwardIfIndex != 0 {
		row := mibIPForwardRow{
			ForwardDest:    dest,
			ForwardMask:    0xFFFFFFFF,
			ForwardPolicy:  0,
			ForwardNextHop: gw,
			ForwardIfIndex: best.ForwardIfIndex,
			ForwardType:    mibIPRouteTypeIndirect,
			ForwardProto:   mibIPProtoNetMgmt,
			ForwardMetric1: 1,
			ForwardMetric2: ^uint32(0),
			ForwardMetric3: ^uint32(0),
			ForwardMetric4: ^uint32(0),
			ForwardMetric5: ^uint32(0),
		}
		if best.ForwardMetric1 > 0 && best.ForwardMetric1 < 10000 {
			// Ensure metric satisfies interface minimum while still beating default routes.
			row.ForwardMetric1 = best.ForwardMetric1
		}
		r, _, _ := procCreateIPForward.Call(uintptr(unsafe.Pointer(&row)))
		if r == 0 {
			return nil
		}
		if r == errorObjectAlreadyExists {
			r2, _, _ := procSetIPForward.Call(uintptr(unsafe.Pointer(&row)))
			if r2 == 0 {
				return nil
			}
		}
	}

	_, _ = RunHiddenCommand("route", "delete", destIP, "mask", "255.255.255.255")
	_, err := RunHiddenCommand("route", "add", destIP, "mask", "255.255.255.255", gateway, "metric", "1")
	return err
}

// DeleteHostRoute removes /32 IPv4 host routes for destIP using the Win32 IP Helper API.
func DeleteHostRoute(destIP string) error {
	dest, ok := ipv4ToNetUint32(destIP)
	if !ok {
		return nil
	}

	var size uint32
	procGetIPForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size > 0 && size < 4<<20 {
		buf := make([]byte, size)
		r, _, _ := procGetIPForwardTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if r == 0 && len(buf) >= 4 {
			count := binary.LittleEndian.Uint32(buf[:4])
			rowSize := int(unsafe.Sizeof(mibIPForwardRow{}))
			deletedAny := false
			for i := uint32(0); i < count; i++ {
				offset := 4 + int(i)*rowSize
				if offset+rowSize > len(buf) {
					break
				}
				row := *(*mibIPForwardRow)(unsafe.Pointer(&buf[offset]))
				if row.ForwardDest == dest && row.ForwardMask == 0xFFFFFFFF {
					dr, _, _ := procDeleteIPForward.Call(uintptr(unsafe.Pointer(&row)))
					if dr == 0 {
						deletedAny = true
					}
				}
			}
			if deletedAny {
				return nil
			}
		}
	}

	_, err := RunHiddenCommand("route", "delete", destIP, "mask", "255.255.255.255")
	return err
}
