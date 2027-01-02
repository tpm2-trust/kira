//go:build unit || !integration

package admin

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tpm2-trust/kira/internal/measure"
)

func TestPCR11PhasesFromListing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
		want  []string
	}{
		{"systemd initrd", systemdInitrd, []string{measure.EnterInitrdWord}},
		{"wired under /etc", systemdInitrdEtc, []string{measure.EnterInitrdWord}},
		{"unit not wired", systemdUnwired, nil},
		{"initramfs-tools", initramfsTools, nil},
		{"empty", nil, nil},
	} {
		if got := pcr11PhasesFromListing(tc.files); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// fakeImages makes an image file per listing and lists each by its file.
func fakeImages(t *testing.T, stub bool, listings map[string][]string) map[string]string {
	t.Helper()
	oldStub, oldFiles, oldImage := measure.BootedViaSystemdStub, ukiInitrdFiles, stubImage
	t.Cleanup(func() {
		measure.BootedViaSystemdStub, ukiInitrdFiles, stubImage = oldStub, oldFiles, oldImage
		phaseCache.Lock()
		phaseCache.m = map[string]phaseEntry{}
		phaseCache.Unlock()
	})
	measure.BootedViaSystemdStub = func() bool { return stub }
	stubImage = func() string { return "" }
	dir := t.TempDir()
	paths := map[string]string{}
	byPath := map[string][]string{}
	for name, files := range listings {
		p := filepath.Join(dir, name+".efi")
		if err := os.WriteFile(p, []byte("image"), 0o600); err != nil {
			t.Fatal(err)
		}
		paths[name], byPath[p] = p, files
	}
	ukiInitrdFiles = func(p string) ([]string, error) { return byPath[p], nil }
	return paths
}

func TestCheckPCR11Source(t *testing.T) {
	spec := func(s string) []measure.PCRSpec {
		t.Helper()
		specs, err := measure.ParsePCRSpecs(s)
		if err != nil {
			t.Fatal(err)
		}
		return specs
	}

	t.Run("no UKI boot", func(t *testing.T) {
		img := fakeImages(t, false, map[string][]string{"systemd": systemdInitrd})
		for _, sel := range []string{"7e,11u:" + img["systemd"], "7e,11s:" + img["systemd"]} {
			err := checkPCR11Source(spec(sel))
			if err == nil || !strings.Contains(err.Error(), "did not go through systemd-stub") {
				t.Errorf("%s: %v", sel, err)
			}
		}
		// Every other source of PCR 11 stays possible without a UKI.
		for _, sel := range []string{"7e,11", "7e,11r", "7e,11e", "0e,2e,4u,7e,8e,9e"} {
			if err := checkPCR11Source(spec(sel)); err != nil {
				t.Errorf("%s: %v", sel, err)
			}
		}
	})

	t.Run("UKI boot", func(t *testing.T) {
		img := fakeImages(t, true, map[string][]string{"systemd": systemdInitrd, "itools": initramfsTools})
		for _, sel := range []string{"7e,11u:" + img["systemd"], "7e,11s:" + img["systemd"], "7e,11u:" + img["itools"]} {
			if err := checkPCR11Source(spec(sel)); err != nil {
				t.Errorf("%s: %v", sel, err)
			}
		}
		err := checkPCR11Source(spec("7e,11s:" + img["itools"]))
		if err == nil || !strings.Contains(err.Error(), "no signature can ever match") {
			t.Errorf("11s on initramfs-tools: %v", err)
		}
	})

	t.Run("listing that failed after the unit", func(t *testing.T) {
		img := fakeImages(t, true, map[string][]string{"partial": systemdInitrd, "short": initramfsTools})
		ukiInitrdFiles = func(p string) ([]string, error) {
			if p == img["partial"] {
				return systemdInitrd, errors.New("unmkinitramfs: zstd failed")
			}
			return initramfsTools[:1], errors.New("unmkinitramfs: zstd failed")
		}
		if err := checkPCR11Source(spec("7e,11s:" + img["partial"])); err != nil {
			t.Errorf("a listing that shows the unit: %v", err)
		}
		if err := checkPCR11Source(spec("7e,11u:" + img["short"])); err == nil || !strings.Contains(err.Error(), "cannot tell") {
			t.Errorf("a failed listing without the unit: %v", err)
		}
	})

	t.Run("image not readable", func(t *testing.T) {
		fakeImages(t, true, nil)
		err := checkPCR11Source(spec("7e,11u:/nonexistent/kira-test.efi"))
		if err == nil {
			t.Error("11u of a missing image was accepted")
		}
	})
}

// measure predicts 11u with the steps of the image's own initrd.
func TestUKIPhasesFromTheImage(t *testing.T) {
	img := fakeImages(t, true, map[string][]string{"systemd": systemdInitrd, "itools": initramfsTools})
	if got, err := measure.UKIPhases(img["systemd"]); err != nil || !slices.Equal(got, []string{measure.EnterInitrdWord}) {
		t.Errorf("systemd initrd: %v %v", got, err)
	}
	if got, err := measure.UKIPhases(img["itools"]); err != nil || len(got) != 0 {
		t.Errorf("initramfs-tools: %v %v", got, err)
	}
}

func TestIsStubImage(t *testing.T) {
	for _, tc := range []struct {
		file, stub string
		want       bool
	}{
		{"/boot/EFI/Linux/arch-linux.efi", "/EFI/Linux/arch-linux.efi", true},
		{"/efi/EFI/Linux/ARCH-LINUX.EFI", "/EFI/Linux/arch-linux.efi", true},
		{"/boot/EFI/Linux/arch-linux-fallback.efi", "/EFI/Linux/arch-linux.efi", false},
		{"/boot/EFI/Linux/other.efi", "/EFI/Linux/arch-linux.efi", false},
	} {
		if got := isStubImage(tc.file, tc.stub); got != tc.want {
			t.Errorf("isStubImage(%q, %q) = %v", tc.file, tc.stub, got)
		}
	}
}
