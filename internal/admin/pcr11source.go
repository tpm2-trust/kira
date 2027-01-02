package admin

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/tpm2-trust/go-uefi-slim/efivar"
	"github.com/tpm2-trust/go-uefi-slim/uki"
	"github.com/tpm2-trust/kira/internal/measure"
)

// PCR 11 from a unified kernel image (11u, 11s) describes what systemd-stub
// measures and what systemd extends after it up to the code screen. Two things
// decide whether such a value can ever be the register's:
//
//   - the machine boots through systemd-stub: without a UKI boot nothing
//     measures the image into PCR 11 (checkPCR11Source refuses);
//   - the steps the image's initrd extends: a systemd initrd extends
//     enter-initrd (systemd-pcrphase-initrd) before kira runs, initramfs-tools
//     extends nothing. They are read from the image itself, the initrd it
//     carries, never from the running boot, whose initrd may be another kind.

func init() {
	measure.UKIPhases = imagePCR11Phases
}

// pcrPhaseUnit is the unit that extends enter-initrd into PCR 11 in a systemd
// initrd.
const pcrPhaseUnit = "systemd-pcrphase-initrd.service"

// pcr11PhasesFromListing is the steps an initrd with these files extends into
// PCR 11 before kira runs: enter-initrd where systemd-pcrphase-initrd is wired
// into a target (a .wants link, as sd-kira's hook checks it), none otherwise.
func pcr11PhasesFromListing(files []string) []string {
	for _, f := range files {
		f = strings.TrimPrefix(strings.TrimSpace(f), "./")
		if path.Base(f) != pcrPhaseUnit {
			continue
		}
		dir := path.Dir(f)
		if !strings.HasSuffix(dir, ".wants") {
			continue
		}
		if parent := path.Dir(dir); parent == "usr/lib/systemd/system" || parent == "etc/systemd/system" {
			return []string{measure.EnterInitrdWord}
		}
	}
	return nil
}

// ukiInitrdFiles lists the initrd a unified kernel image carries: its .initrd
// section, written to a file the distribution's lister reads (listImage).
// A var for the tests.
var ukiInitrdFiles = func(ukiPath string) ([]string, error) {
	img, err := uki.Open(ukiPath)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ukiPath, err)
	}
	defer img.Close()
	data, err := img.SectionData(".initrd")
	if errors.Is(err, uki.ErrNoSection) {
		return nil, fmt.Errorf("%s carries no initrd (.initrd): what the boot's initrd extends is not in the image", ukiPath)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ukiPath, err)
	}
	f, err := os.CreateTemp("", "kira-uki-initrd-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return listImage(f.Name())
}

// phaseCache holds an image's steps by path and modification: seal and approve
// ask for each spec, the listing unpacks the whole initrd.
var phaseCache = struct {
	sync.Mutex
	m map[string]phaseEntry
}{m: map[string]phaseEntry{}}

type phaseEntry struct {
	mod    time.Time
	phases []string
}

// imagePCR11Phases is the steps the image at ukiPath extends into PCR 11 before
// kira runs (measure.UKIPhases).
func imagePCR11Phases(ukiPath string) ([]string, error) {
	st, err := os.Stat(ukiPath)
	if err != nil {
		return nil, fmt.Errorf("unified kernel image %s: %w", ukiPath, err)
	}
	phaseCache.Lock()
	defer phaseCache.Unlock()
	if e, ok := phaseCache.m[ukiPath]; ok && e.mod.Equal(st.ModTime()) {
		return e.phases, nil
	}
	// A listing that shows the unit wired is conclusive even when the lister
	// failed after it (an image of concatenated archives); one that failed
	// without it cannot tell: it might have stopped before the unit.
	files, err := ukiInitrdFiles(ukiPath)
	phases := pcr11PhasesFromListing(files)
	if err != nil && len(phases) == 0 {
		return nil, fmt.Errorf("cannot tell which of systemd's steps the initrd of %s extends into PCR 11: %w", ukiPath, err)
	}
	phaseCache.m[ukiPath] = phaseEntry{mod: st.ModTime(), phases: phases}
	return phases, nil
}

// stubImage is the image systemd-stub reports it booted (its
// StubImageIdentifier variable, a path on the EFI system partition), or "".
// A var for the tests.
var stubImage = func() string {
	_, data, err := efivar.Store{}.Read("StubImageIdentifier", loaderInfoGUID)
	if err != nil || len(data) < 2 {
		return ""
	}
	u := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		c := uint16(data[i]) | uint16(data[i+1])<<8
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return strings.ReplaceAll(string(utf16.Decode(u)), `\`, "/")
}

// loaderInfoGUID is the vendor GUID of the variables systemd-boot and
// systemd-stub set for the OS.
var loaderInfoGUID = efivar.MustParseGUID("4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")

// isStubImage reports whether file is the image the stub names (a path on the
// ESP, e.g. /EFI/Linux/x.efi), wherever the ESP is mounted. FAT ignores case.
func isStubImage(file, stub string) bool {
	return strings.HasSuffix(strings.ToLower(filepath.ToSlash(file)), strings.ToLower("/"+strings.TrimPrefix(stub, "/")))
}

// checkPCR11Source refuses PCR 11 from an image (11u, 11s) where its value can
// never be the register's, and says what is possible instead:
//
//   - this boot did not go through systemd-stub: no UKI boots, and nothing
//     measures one;
//   - 11s, signed for systemd's enter-initrd, on an image whose initrd does not
//     extend it (initramfs-tools): no signature can match.
//
// 11u on an initrd without systemd is not refused: its value is predicted
// without the step (imagePCR11Phases). A file that is not the image the stub
// booted is said, not refused: the next image may have another name.
func checkPCR11Source(specs []measure.PCRSpec) error {
	for _, s := range specs {
		if s.Index != measure.TPM2PCRKernelBoot || !s.Source.FromImage() {
			continue
		}
		if !measure.BootedViaSystemdStub() {
			return fmt.Errorf("PCR 11%s needs a unified kernel image that boots: this boot did not go through systemd-stub, "+
				"so nothing measures an image into PCR 11.\n"+
				"  Use 11e (this boot's event log) or 11 (the register); on GRUB, PCRs 8e and 9e hold the kernel command line and the initrd",
				s.Source.Suffix())
		}
		phases, err := imagePCR11Phases(s.Command)
		if err != nil {
			return err
		}
		if s.Source == measure.PCRSourceSigned && len(phases) == 0 {
			return fmt.Errorf("PCR 11s: the PCR key signs PCR 11 for systemd's %s, and the initrd of %s does not extend it "+
				"(no %s: not a systemd initrd), so no signature can ever match.\n"+
				"  Use 11u:%s, predicted from the image without the step",
				measure.EnterInitrdWord, s.Command, pcrPhaseUnit, s.Command)
		}
		if stub := stubImage(); stub != "" && !isStubImage(s.Command, stub) {
			fmt.Printf("Note: PCR 11 is computed from %s; this boot's image was %s. The sealed value holds for a boot of %s.\n",
				s.Command, stub, s.Command)
		}
	}
	return nil
}
