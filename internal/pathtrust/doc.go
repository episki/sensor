// Package pathtrust decides, on Unix, whether a file the sensor relies on (the
// osqueryi binary, the local config file) is one only root or the sensor's own
// user could have put there: the file and every directory and symlink on the
// way to it. It is the one place that walks a path for that purpose.
//
// It is Unix-only; Windows uses package winacl, and there this package is
// empty.
package pathtrust
