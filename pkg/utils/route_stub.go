//go:build !windows

package utils

func AddHostRoute(destIP, gateway string) error {
	return nil
}

func DeleteHostRoute(destIP string) error {
	return nil
}
