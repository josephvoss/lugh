package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/go-piv/piv-go/v2/piv"
)

type manifestReader interface {
	runtimeToken
	pqObjectReader
}

// A nil confirmation callback means check only, including seed verification.
func recoverManifest(card interface {
	manifestReader
	pqObjectCard
}, slots []setupSlot, out io.Writer, verifyPIN func() error,
	confirm func(string) (bool, error)) error {
	serial, err := readSetupSerial(card)
	if err != nil {
		return err
	}
	if err := requireMissingManifest(card, serial); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, msgRecoveryDevice, serial); err != nil {
		return err
	}
	pins, root, err := checkManifestRecovery(card, serial, slots, verifyPIN)
	if err != nil {
		return err
	}
	for _, s := range pins.Slots {
		if _, err := fmt.Fprintf(out, msgRecoveryIdentity, s.Slot, s.Name,
			s.Purpose, setupPublicFingerprint(s.Public)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(out, msgRecoveryVerified, len(pins.Slots),
		len(pins.Records), cardManifestObject, len(root)); err != nil {
		return err
	}
	if confirm == nil {
		_, err := fmt.Fprintln(out, msgRecoveryCheckOnly)
		return err
	}
	ok, err := confirm(promptRecoveryManifest)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New(msgRecoveryDeclined)
	}

	// Replan from live keys after confirmation. On older cards attestation
	// can clear PIN verification, so prompt again rather than save the PIN.
	if supportsKeyInfo(card) {
		verifyPIN = nil
	}
	_, current, err := checkManifestRecovery(card, serial, slots, verifyPIN)
	if err != nil {
		return err
	}
	if !bytes.Equal(root, current) {
		return errors.New(msgRecoveryChanged)
	}

	// Never probe for default credentials or initialize missing metadata.
	data, err := card.ReadObject(0x5fc109)
	defer clear(data)
	if err != nil {
		return fmt.Errorf(setupMsgReadObject, 0x5fc109, err)
	}
	mgmt, err := setupManagementKey(data)
	if err != nil {
		return err
	}
	defer clear(mgmt)

	// PUT DATA can replace an existing object. Require absence right up
	// to the single write.
	if err := requireMissingManifest(card, serial); err != nil {
		return err
	}
	err = writeCardManifestObject(card, mgmt, cardManifestObject, root)
	if err != nil {
		return err
	}
	if err := verifyPublishedEnrollment(card, pins); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, msgRecoveryComplete)
	return err
}

func requireMissingManifest(card manifestReader, serial uint32) error {
	if needsObjectStaging(card.Version()) {
		if _, err := unusedSetupBackupPath(serial); err != nil {
			return err
		}
	}
	root, err := readSetupObject(card, cardManifestObject)
	if err != nil {
		return err
	}
	if root.Present {
		return errors.New(msgRecoveryPresent)
	}
	return nil
}

// Accept only explicit keeps and adoptions, not the planner's implicit
// legacy Authentication key.
func checkManifestRecovery(card manifestReader, serial uint32,
	slots []setupSlot, verifyPIN func() error) (*enrollmentPins, []byte, error) {
	plan, err := planSetupReconciliation(card, serial, slots, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	index := &pqIndex{Serial: serial}
	kept := 0
	for _, c := range plan.changes {
		s := c.slot
		state := plan.cardSlots[s.Slot.Key]
		if c.skip && !s.isSplit() && !state.occupied {
			continue // Setup skips empty classical slots instead of creating keys.
		}
		if c.skip || c.generate || c.replace || c.newPQ || !state.knownPolicy ||
			s.isPaired() || s.isSplit() && c.adopt == nil {
			return nil, nil, fmt.Errorf(msgRecoveryMismatch, s.Slot)
		}
		kept++
		if s.isSplit() {
			index.Keys = append(index.Keys, *c.adopt)
			continue
		}
		cert, err := readClassicalCertificate(card, s.Slot)
		if err != nil && !errors.Is(err, piv.ErrNotFound) {
			return nil, nil, err
		}
		if cert != nil && !setupPublicEqual(cert.PublicKey, c.public) {
			return nil, nil, fmt.Errorf(msgRecoveryMismatch, s.Slot)
		}
	}
	if kept != len(plan.slots) || len(index.Keys) == 0 {
		return nil, nil, errors.New(msgRecoveryConfig)
	}
	info := splitKeyInfo(card, serial)
	err = validateSplitEnrollment(index, serial, plan.slots, info)
	if err != nil {
		return nil, nil, err
	}
	pins, err := makeEnrollmentPins(card, serial, plan.slots, index)
	if err != nil {
		return nil, nil, err
	}
	root, err := matchRecoveryShards(card, pins)
	if err != nil {
		return nil, nil, err
	}
	if verifyPIN != nil {
		if err := verifyPIN(); err != nil {
			return nil, nil, err
		}
	}
	if err := verifyRecoverySeeds(card, plan, index); err != nil {
		return nil, nil, err
	}
	return pins, root, nil
}

// Without a root, do not guess between banks or ignore leftover shards.
// A split-only layout references certificates and requires no public shards.
func matchRecoveryShards(card pqObjectReader,
	pins *enrollmentPins) ([]byte, error) {
	bank := byte(1) // Normal first publication after a pending marker.
	var stored [][]byte
	for b := range byte(2) {
		for i := range cardManifestMaxShards {
			v, err := readSetupObject(card, cardManifestShardTag(b, i))
			if err != nil {
				return nil, err
			}
			if !v.Present {
				continue
			}
			if i != len(stored) || len(stored) > 0 && b != bank {
				return nil, errors.New(msgRecoveryShards)
			}
			bank = b
			stored = append(stored, v.Data)
		}
	}
	root, expected, err := cardManifestEncode(pins, bank)
	if err != nil {
		return nil, err
	}
	if !slices.EqualFunc(stored, expected, bytes.Equal) {
		return nil, errors.New(msgRecoveryShards)
	}
	return root, nil
}

// Check even unselected slots and stale bindings. No owned seed may be
// omitted, and no external hybrid may be adopted in place of an owned one.
func verifyRecoverySeeds(card pqObjectReader, plan setupReconciliation,
	index *pqIndex) error {
	var key []byte
	if planNeedsExistingIrisKey(card, setupState{}, plan, nil) {
		var err error
		key, err = readCardPQKey(card)
		if err != nil {
			return err
		}
		defer clear(key)
	}
	for _, slot := range pivIdentitySlots() {
		id := byte(slot.Key)
		record := setupPQRecord(index, id)
		obj, err := readCardPQObject(card, id)
		if record == nil && (errors.Is(err, piv.ErrNotFound) ||
			errors.Is(err, errForeignCardPQObject)) {
			continue
		}
		if err != nil {
			return err
		}
		if record == nil {
			clearCardPQObject(obj)
			if obj.owner >= 0 {
				return fmt.Errorf(setupMsgUnselectedPendingSeed, id)
			}
			continue
		}
		if !obj.ownsHybrid() {
			clearCardPQObject(obj)
			return fmt.Errorf(setupMsgPendingSeedNotOwned, id)
		}
		sealed := cardSlotSealed(plan.cardSlots, id)
		seed, err := cardPQOpenEntry(obj, key, record, sealed)
		clear(seed)
		clearCardPQObject(obj)
		if err != nil {
			return fmt.Errorf(setupMsgAuthenticateHybrid, slot, err)
		}
	}
	return nil
}
