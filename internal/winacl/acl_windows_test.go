//go:build windows

package winacl

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		name string
		sddl string
		mask windows.ACCESS_MASK
		want string // "" = passes; else a substring of the error
	}{
		{"system and admins only", "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", ModifyRights | ReadRights, ""},
		{"trustedinstaller owner", "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464D:P(A;;FA;;;SY)", ModifyRights, ""},
		{"users may read and run a binary", "O:SYD:P(A;;FA;;;SY)(A;;0x1200a9;;;BU)", ModifyRights, ""},
		{"users may not read the credentials", "O:BAD:P(A;;FA;;;SY)(A;;FR;;;BU)", ModifyRights | ReadRights, "access"},
		{"user owner", "O:BUD:P(A;;FA;;;SY)", ModifyRights, "owned by"},
		{"everyone may write", "O:BAD:P(A;;FA;;;SY)(A;;FW;;;WD)", ModifyRights, "access"},
		{"authenticated users may delete", "O:BAD:P(A;;FA;;;SY)(A;;SD;;;AU)", ModifyRights, "access"},
		{"users may take ownership", "O:BAD:(A;;WO;;;BU)", ModifyRights, "access"},
		{"generic all to users", "O:BAD:(A;;GA;;;BU)", ModifyRights, "access"},
		{"inherit-only ACE does not apply to the object", "O:SYD:P(A;;FA;;;SY)(A;OICIIO;FA;;;BU)", ModifyRights, ""},
		{"inherited ACE applies", "O:SYD:(A;OICIID;FA;;;BU)", ModifyRights, "access"},
		{"deny ACE never helps", "O:BAD:(D;;FA;;;BU)(A;;FA;;;BU)", ModifyRights, "access"},
		{"null DACL", "O:BAD:NO_ACCESS_CONTROL", ModifyRights, "NULL DACL"},
		{"no DACL", "O:BA", ModifyRights, "no DACL"},
		{"empty DACL grants nothing", "O:BAD:P", ModifyRights | ReadRights, ""},
		// C:\ on a default install: Authenticated Users may create folders
		// (append data) in the root, which does not let them replace one.
		{"drive root", "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)(A;;LC;;;AU)", ReplaceChildRights, ""},
		// The same root is not a safe directory to hold the binary itself.
		{"drive root as the binary's directory", "O:SYD:P(A;OICI;FA;;;SY)(A;;LC;;;AU)", ModifyRights | FileDeleteChild, "access"},
		{"delete child on a parent", "O:SYD:P(A;;FA;;;SY)(A;;0x40;;;BU)", ReplaceChildRights, "access"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(c.sddl)
			if err != nil {
				t.Fatalf("SDDL %q: %v", c.sddl, err)
			}
			err = Check(sd, c.mask, Trusted)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("Check = %v, want pass", err)
			case c.want != "" && err == nil:
				t.Fatalf("Check passed, want an error containing %q", c.want)
			case c.want != "" && !strings.Contains(err.Error(), c.want):
				t.Fatalf("Check = %v, want it to mention %q", err, c.want)
			}
		})
	}
}
