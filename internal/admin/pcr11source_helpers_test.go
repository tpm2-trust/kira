package admin

import (
	"testing"

	"github.com/tpm2-trust/kira/internal/measure"
)

// Listings as lsinitcpio and lsinitramfs print them (with and without "./").
var (
	systemdInitrd = []string{
		"./usr/lib/systemd/system/systemd-pcrphase-initrd.service",
		"./usr/lib/systemd/system/initrd.target.wants/systemd-pcrphase-initrd.service",
		"./usr/bin/kira-boot",
	}
	systemdInitrdEtc = []string{
		"usr/lib/systemd/system/systemd-pcrphase-initrd.service",
		"etc/systemd/system/initrd.target.wants/systemd-pcrphase-initrd.service",
	}
	// The unit is there but nothing starts it: it extends nothing.
	systemdUnwired = []string{
		"usr/lib/systemd/system/systemd-pcrphase-initrd.service",
		"usr/lib/systemd/system/initrd.target.wants/systemd-udevd.service",
	}
	// initramfs-tools: no systemd at all.
	initramfsTools = []string{
		"scripts/init-premount/kira",
		"scripts/local-top/cryptroot",
		"usr/bin/kira-boot",
		"usr/lib/cryptsetup/scripts/kira",
	}
)

// asSystemdUKIBoot makes every image a systemd initrd's, booted through
// systemd-stub: for tests whose images carry a placeholder in place of an
// initrd.
func asSystemdUKIBoot(t *testing.T) {
	t.Helper()
	oldStub, oldFiles := measure.BootedViaSystemdStub, ukiInitrdFiles
	t.Cleanup(func() {
		measure.BootedViaSystemdStub, ukiInitrdFiles = oldStub, oldFiles
		phaseCache.Lock()
		phaseCache.m = map[string]phaseEntry{}
		phaseCache.Unlock()
	})
	measure.BootedViaSystemdStub = func() bool { return true }
	ukiInitrdFiles = func(string) ([]string, error) { return systemdInitrd, nil }
}
