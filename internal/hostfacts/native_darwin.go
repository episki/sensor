//go:build darwin

package hostfacts

import (
	"bytes"
	"encoding/xml"
	"os"
)

// nativeHardwareUUID: the IOPlatformUUID needs IOKit (cgo) or ioreg (a
// process); the sensor uses neither, so without osquery a macOS host keeps the
// identity it was given at enrollment.
func nativeHardwareUUID() string { return "" }

func nativeOS() (name, version, build string) {
	b, err := os.ReadFile("/System/Library/CoreServices/SystemVersion.plist")
	if err != nil {
		return "macOS", "", ""
	}
	kv := plistStrings(b)
	return firstNonEmpty(kv["ProductName"], "macOS"), kv["ProductVersion"], kv["ProductBuildVersion"]
}

// plistStrings reads the top-level <key>/<string> pairs of an XML plist.
func plistStrings(b []byte) map[string]string {
	out := map[string]string{}
	dec := xml.NewDecoder(bytes.NewReader(b))
	var key, cur string
	for {
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		switch t := tok.(type) {
		case xml.StartElement:
			cur = t.Name.Local
		case xml.CharData:
			switch cur {
			case "key":
				key = string(t)
			case "string":
				if key != "" {
					out[key] = string(t)
					key = ""
				}
			}
		case xml.EndElement:
			cur = ""
		}
	}
}

// nativePatchLevel: macOS's patch level is its product version (os_version).
func nativePatchLevel(*Native) {}
