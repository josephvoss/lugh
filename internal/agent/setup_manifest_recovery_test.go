package agent

import (
	"bytes"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

// Model the old direct-write path losing the root after writing the public
// shard. Retain the original root to test that a present one is rejected.
func lostManifest(t *testing.T) (*recoveryTestToken, parsedConfig, []byte) {
	t.Helper()
	enrollmentTestEnv(t)
	card := newRecoveryTestToken()
	card.version = piv.Version{Major: 5, Minor: 4, Patch: 2}
	_, cert := legacyAttestationFixture(t)
	auth := piv.SlotAuthentication
	card.infos[auth] = reconcileInfo(cert.PublicKey, piv.AlgorithmEC256)
	card.certs = map[piv.Slot]*x509.Certificate{auth: cert}
	cfg := loadPlacementConfig(t, `identities:
  - {name: login, algorithm: ssh-classical, piv-slot: "9a"}
  - {name: empty, algorithm: ecdh-classical, piv-slot: "9d"}
  - {name: sign, algorithm: ssh-mldsa87-p384, piv-slot: "95"}
  - {name: kem, algorithm: mlkem768p384, piv-slot: "94"}
`)
	cfg, err := cfg.forDevice(card)
	mustSetup(t, err)
	recoveryTestEnroll(t, card, cfg.Slots)
	root := card.objects[cardManifestObject]
	delete(card.objects, cardManifestObject)
	card.objects[0x5fc109] = append([]byte{0x88, 26, 0x89, 24},
		bytes.Repeat([]byte{7}, 24)...)
	card.writes = nil
	return card, cfg, root
}

func (c *recoveryTestToken) recover(cfg parsedConfig, out io.Writer,
	verifyPIN func() error, confirm func(string) (bool, error)) error {
	slots, err := preflightSetup(c.version, cfg.Slots)
	if err != nil {
		return err
	}
	return recoverManifest(c, slots, out, verifyPIN, confirm)
}

func TestManifestRecoveryRequiresConfig(t *testing.T) {
	// -config= must stop before checkpoint resume or implicit slot selection.
	for _, mode := range []string{"check", "write"} {
		err := runSetup(&setupDevice{}, "", true, mode)
		if err == nil || err.Error() != msgRecoveryConfig {
			t.Fatalf("%s: expected explicit config error, got %v", mode, err)
		}
	}
}

func (c *recoveryTestToken) unlock() error {
	if c.verified {
		return errors.New("repeated PIN prompt")
	}
	c.verified = true
	return nil
}

func (c *recoveryTestToken) snapshotObjects() map[uint32][]byte {
	objects := make(map[uint32][]byte)
	for tag, data := range c.objects {
		objects[tag] = bytes.Clone(data)
	}
	return objects
}

func TestManifestRecoveryCheck(t *testing.T) {
	card, cfg, _ := lostManifest(t)
	before := card.snapshotObjects()
	var report bytes.Buffer
	mustSetup(t, card.recover(cfg, &report, card.unlock, nil))
	pub, err := ssh.NewPublicKey(card.infos[piv.SlotAuthentication].PublicKey)
	mustSetup(t, err)
	if !card.verified || card.managementRead || len(card.writes) != 0 ||
		!maps.EqualFunc(before, card.objects, bytes.Equal) ||
		!strings.Contains(report.String(), ssh.FingerprintSHA256(pub)) ||
		!strings.Contains(report.String(), msgRecoveryCheckOnly) ||
		strings.Count(report.String(), "SHA256:") != 3 ||
		strings.Contains(report.String(), "empty") {
		t.Fatalf("unexpected diagnostic: %s, writes %x", &report, card.writes)
	}
	checkNoStaging(t)
}

func checkNoStaging(t *testing.T) {
	t.Helper()
	files, err := os.ReadDir(os.Getenv("HOME"))
	mustSetup(t, err)
	if len(files) != 0 {
		t.Fatal("manifest-only recovery staged objects on disk")
	}
}

func TestManifestRecoveryRefusesExistingManifest(t *testing.T) {
	card, cfg, root := lostManifest(t)
	card.objects[cardManifestObject] = root
	card.infoErrors = map[piv.Slot]error{
		piv.SlotAuthentication: io.ErrUnexpectedEOF,
	}
	err := card.recover(cfg, io.Discard, card.unlock, nil)
	if err == nil || err.Error() != msgRecoveryPresent ||
		card.verified || card.managementRead || len(card.writes) != 0 {
		t.Fatalf("expected manifest refusal before slot inspection, got %v", err)
	}
}

func TestManifestRecoveryRefusesUnsafeLayouts(t *testing.T) {
	for _, name := range []string{
		"omitted seed", "stale seed", "unowned seed", "corrupt seed",
		"replacement", "implicit identity", "stale cert",
		"missing shard", "ambiguous bank", "checkpoint",
	} {
		t.Run(name, func(t *testing.T) {
			card, cfg, _ := lostManifest(t)
			switch name {
			case "omitted seed":
				cfg.Slots = cfg.Slots[:3]
			case "stale seed":
				card.objects[cardPQDataTag(0x82)] = card.objects[cardPQDataTag(0x94)]
			case "unowned seed":
				obj, err := readCardPQObject(card, 0x94)
				mustSetup(t, err)
				data := append([]byte(cardPQDataMagic), obj.binding...)
				entry := obj.entries[obj.hybrid].raw
				card.objects[cardPQDataTag(0x94)] = append(data, entry...)
			case "corrupt seed":
				data := card.objects[cardPQDataTag(0x95)]
				data[len(data)-1]++
			case "replacement":
				cfg.Slots[2].pinPolicy = piv.PINPolicyNever
			case "implicit identity":
				cfg.Slots = cfg.Slots[1:] // Setup would retain 9a implicitly.
			case "stale cert":
				card.certs[piv.SlotAuthentication], _ = legacyAttestationFixture(t)
			case "missing shard":
				delete(card.objects, cardManifestBank1)
			case "ambiguous bank":
				card.objects[cardManifestBank0] = card.objects[cardManifestBank1]
			case "checkpoint":
				path, err := setupBackupPath(card.serial)
				mustSetup(t, err)
				mustSetup(t, os.MkdirAll(filepath.Dir(path), 0700))
				mustSetup(t, os.WriteFile(path, []byte("unfinished"), 0600))
			}
			confirm := func(string) (bool, error) {
				t.Fatal("offered to write an unsafe layout")
				return false, nil
			}
			err := card.recover(cfg, io.Discard, card.unlock, confirm)
			if err == nil || card.managementRead || len(card.writes) != 0 {
				t.Fatalf("unsafe recovery: writes %x, err %v", card.writes, err)
			}
		})
	}
}

func TestManifestRecoveryWrite(t *testing.T) {
	card, cfg, root := lostManifest(t)
	want := card.snapshotObjects()
	want[cardManifestObject] = root
	certs, generations := maps.Clone(card.certs), card.generations
	approve := func(string) (bool, error) {
		if !card.verified || card.managementRead || len(card.writes) != 0 {
			t.Fatal("confirmation out of order")
		}
		return true, nil
	}
	mustSetup(t, card.recover(cfg, io.Discard, card.unlock, approve))
	if !slices.Equal(card.writes, []uint32{cardManifestObject}) ||
		!maps.EqualFunc(want, card.objects, bytes.Equal) ||
		!maps.Equal(certs, card.certs) || card.generations != generations ||
		card.serialAfterPIN {
		t.Fatalf("did not restore only the original manifest: %x", card.writes)
	}
	checkNoStaging(t)

	card.verified = false
	slots, err := resolveRuntimeSlots(card, parsedConfig{})
	mustSetup(t, err)
	if len(slots) != 3 {
		t.Fatalf("recovered %d identities, want 3", len(slots))
	}
	_, err = resolveRuntimeSlots(card, cfg)
	mustSetup(t, err)
}

func TestManifestRecoveryAuthorization(t *testing.T) {
	for _, mode := range []string{"wrong PIN", "decline", "no terminal",
		"new root", "changed shard", "changed seed", "changed policy",
		"bad management key", "write failed"} {
		t.Run(mode, func(t *testing.T) {
			card, cfg, root := lostManifest(t)
			err := card.recover(cfg, io.Discard, func() error {
				if mode == "wrong PIN" {
					return errors.New("PIN rejected")
				}
				return card.unlock()
			}, func(string) (bool, error) {
				switch mode {
				case "wrong PIN":
					t.Fatal("asked for approval after failed PIN verification")
				case "decline":
					return false, nil
				case "no terminal":
					return false, io.EOF
				case "new root":
					card.objects[cardManifestObject] = root
				case "changed shard":
					card.objects[cardManifestBank1][0]++
				case "changed seed":
					delete(card.objects, cardPQDataTag(0x95))
				case "changed policy":
					slot := cfg.Slots[2].Slot
					info := card.infos[slot]
					info.TouchPolicy = piv.TouchPolicyNever
					card.infos[slot] = info
				case "bad management key":
					delete(card.objects, 0x5fc109)
				case "write failed":
					card.failPublication = true
				}
				return true, nil
			})
			var want []uint32
			if mode == "write failed" {
				want = []uint32{cardManifestObject}
			}
			if err == nil || !slices.Equal(card.writes, want) {
				t.Fatalf("unexpected writes %x, err %v", card.writes, err)
			}
		})
	}
}
