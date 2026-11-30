//go:build !linux && !darwin && !windows

package hostfacts

import "runtime"

func nativeHardwareUUID() string { return "" }

func nativeOS() (name, version, build string) { return runtime.GOOS, "", "" }

func nativePatchLevel(*Native) {}
