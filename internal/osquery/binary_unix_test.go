//go:build !windows

package osquery

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// layout builds a private root (0755, owned by the test user, who is a
// trusted owner) and returns it with its symlinks resolved.
func layout(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func mkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func mkexe(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestCheckBinaryAccepts(t *testing.T) {
	root := layout(t)
	mkdir(t, filepath.Join(root, "opt/bin"), 0o755)
	exe := filepath.Join(root, "opt/bin/osqueryi")
	mkexe(t, exe, 0o755)
	mkdir(t, filepath.Join(root, "usr/bin"), 0o755)
	symlink(t, exe, filepath.Join(root, "usr/bin/abs-link"))
	symlink(t, "../../opt/bin/osqueryi", filepath.Join(root, "usr/bin/rel-link"))
	symlink(t, "rel-link", filepath.Join(root, "usr/bin/two-hops"))
	// A sticky directory others can write (like /tmp) is fine when the
	// entries taken from it have trusted owners.
	mkdir(t, filepath.Join(root, "tmp"), os.ModeSticky|0o777)
	mkdir(t, filepath.Join(root, "tmp/mine"), 0o755)
	mkexe(t, filepath.Join(root, "tmp/mine/osqueryi"), 0o755)

	for _, c := range []struct{ path, want string }{
		{exe, exe},
		{filepath.Join(root, "usr/bin/abs-link"), exe},
		{filepath.Join(root, "usr/bin/rel-link"), exe},
		{filepath.Join(root, "usr/bin/two-hops"), exe},
		{filepath.Join(root, "usr/bin/../../opt/./bin/osqueryi"), exe},
		{filepath.Join(root, "tmp/mine/osqueryi"), filepath.Join(root, "tmp/mine/osqueryi")},
	} {
		got, err := checkBinary(c.path)
		if err != nil {
			t.Errorf("checkBinary(%s) = %v, want accepted", c.path, err)
			continue
		}
		if got != c.want {
			t.Errorf("checkBinary(%s) resolved to %s, want %s", c.path, got, c.want)
		}
	}
}

func TestCheckBinaryRefuses(t *testing.T) {
	root := layout(t)
	good := filepath.Join(root, "good")
	mkdir(t, good, 0o755)
	goodExe := filepath.Join(good, "osqueryi")
	mkexe(t, goodExe, 0o755)

	cases := map[string]func() string{
		"group-writable binary": func() string {
			p := filepath.Join(good, "gw")
			mkexe(t, p, 0o775)
			return p
		},
		"world-writable binary": func() string {
			p := filepath.Join(good, "ww")
			mkexe(t, p, 0o757)
			return p
		},
		"not executable": func() string {
			p := filepath.Join(good, "noexec")
			mkexe(t, p, 0o644)
			return p
		},
		"group-writable directory": func() string {
			d := filepath.Join(root, "gwdir")
			mkdir(t, d, 0o775)
			mkexe(t, filepath.Join(d, "osqueryi"), 0o755)
			return filepath.Join(d, "osqueryi")
		},
		"world-writable ancestor": func() string {
			d := filepath.Join(root, "wwanc")
			mkdir(t, filepath.Join(d, "inner/bin"), 0o755)
			if err := os.Chmod(d, 0o777); err != nil {
				t.Fatal(err)
			}
			mkexe(t, filepath.Join(d, "inner/bin/osqueryi"), 0o755)
			return filepath.Join(d, "inner/bin/osqueryi")
		},
		"group-writable ancestor of a symlink target": func() string {
			d := filepath.Join(root, "gwtarget")
			mkdir(t, filepath.Join(d, "bin"), 0o755)
			if err := os.Chmod(d, 0o775); err != nil {
				t.Fatal(err)
			}
			mkexe(t, filepath.Join(d, "bin/osqueryi"), 0o755)
			link := filepath.Join(good, "to-gwtarget")
			symlink(t, filepath.Join(d, "bin/osqueryi"), link)
			return link
		},
		"symlink in a world-writable directory": func() string {
			d := filepath.Join(root, "wwlink")
			mkdir(t, d, 0o777)
			symlink(t, goodExe, filepath.Join(d, "osqueryi"))
			return filepath.Join(d, "osqueryi")
		},
		"middle hop in a writable directory": func() string {
			d := filepath.Join(root, "wwhop")
			mkdir(t, d, 0o777)
			symlink(t, goodExe, filepath.Join(d, "hop"))
			link := filepath.Join(good, "via-hop")
			symlink(t, filepath.Join(d, "hop"), link)
			return link
		},
		"symlinked ancestor into a writable tree": func() string {
			d := filepath.Join(root, "wwtree")
			mkdir(t, filepath.Join(d, "bin"), 0o755)
			mkexe(t, filepath.Join(d, "bin/osqueryi"), 0o755)
			if err := os.Chmod(d, 0o777); err != nil {
				t.Fatal(err)
			}
			symlink(t, filepath.Join(d, "bin"), filepath.Join(good, "bindir"))
			return filepath.Join(good, "bindir/osqueryi")
		},
		"symlink loop": func() string {
			symlink(t, "loop-b", filepath.Join(good, "loop-a"))
			symlink(t, "loop-a", filepath.Join(good, "loop-b"))
			return filepath.Join(good, "loop-a")
		},
		"directory": func() string { return good },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			p := setup()
			if got, err := checkBinary(p); err == nil {
				t.Fatalf("checkBinary(%s) accepted (resolved %s)", p, got)
			}
		})
	}
}

// Ownership: the test user owns everything it creates, so narrowing the
// trusted owners to root alone shows an untrusted owner is refused, for the
// binary and for a directory above it.
func TestCheckBinaryRefusesUntrustedOwner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: every test file has a trusted owner")
	}
	root := layout(t)
	mkdir(t, filepath.Join(root, "bin"), 0o755)
	exe := filepath.Join(root, "bin/osqueryi")
	mkexe(t, exe, 0o755)

	saved := trustedOwner
	t.Cleanup(func() { trustedOwner = saved })
	me := uint32(os.Geteuid())
	trustedOwner = func(uid uint32) bool { return uid == 0 }
	_, err := checkBinary(exe)
	if err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("user-owned path accepted with root-only trust: %v", err)
	}
	// Control: trusting the user again accepts the same path.
	trustedOwner = func(uid uint32) bool { return uid == 0 || uid == me }
	if _, err := checkBinary(exe); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// The runner executes the resolved file, not the configured link.
func TestRunExecutesTheResolvedPath(t *testing.T) {
	r := newRunner(t, "rows")
	exe, err := filepath.EvalSymlinks(r.Path)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(r.WorkDir, "osqueryi-link")
	symlink(t, exe, link)
	r.Path = link
	if _, err := r.Run(context.Background(), "SELECT * FROM system_info;"); err != nil {
		t.Fatal(err)
	}
	argv0, _ := os.ReadFile(filepath.Join(r.WorkDir, "argv0.txt"))
	if string(argv0) != exe {
		t.Fatalf("executed %q, want the resolved %q", argv0, exe)
	}
}
