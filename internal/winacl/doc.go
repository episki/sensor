// Package winacl judges Windows security descriptors for the sensor: whether
// a file or directory it relies on (the osqueryi binary and the directories
// above it, the credentials file) can be read or changed by anyone other than
// SYSTEM, Administrators or TrustedInstaller. It is the one place that
// decides which principals are trusted and which access rights matter.
//
// It is Windows-only; on other systems the package is empty.
package winacl
