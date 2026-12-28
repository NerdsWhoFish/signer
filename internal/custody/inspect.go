package custody

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// GnuPG reports a primary stub as gnu-dummy and a protected subkey's
// encrypted secret portion as [v4 protected]. Check the export before
// importing it so even a rejected secret primary never reaches the agent.
func verifyPackets(data []byte) error {
	var kind string
	var primary, subkeys int
	var dummy, protected int
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "# off=") {
			fields := strings.Fields(line)
			if len(fields) < 4 || primary == 0 && fields[3] != "tag=5" {
				return errors.New("worker bundle must begin with a primary stub")
			}
			kind = fields[3]
			switch kind {
			case "tag=5":
				primary++
			case "tag=7":
				subkeys++
			case "tag=2", "tag=13", "tag=17":
			default:
				return errors.New("unsupported packet in worker bundle")
			}
		}
		if kind == "tag=5" && strings.HasPrefix(line, "\tgnu-dummy, algo: 0,") {
			dummy++
		}
		if kind == "tag=7" && strings.HasPrefix(line, "\tskey[") && strings.HasSuffix(line, ": [v4 protected]") {
			protected++
		}
	}
	if primary != 1 || dummy != 1 || subkeys != 3 || protected != subkeys {
		return errors.New("worker bundle must contain a primary stub and exactly three protected v4 subkeys")
	}
	return nil
}

func hexID(value string) bool {
	return len(value) == 40 && strings.Trim(value, "0123456789ABCDEF") == ""
}

func (i Identity) byRole() map[string]Subkey {
	return map[string]Subkey{"a": i.Authentication, "s": i.Signing, "e": i.Encryption}
}

func (i Identity) validate() error {
	if !hexID(i.PrimaryFingerprint) || i.SSHPublicKey == nil || i.SSHPublicKey.Type() != ssh.KeyAlgoED25519 {
		return errors.New("worker requires a v4 primary fingerprint and an Ed25519 SSH public key")
	}
	fingerprints := map[string]bool{i.PrimaryFingerprint: true}
	grips := make(map[string]bool)
	for _, subkey := range i.byRole() {
		if !hexID(subkey.Fingerprint) || !hexID(subkey.Keygrip) ||
			fingerprints[subkey.Fingerprint] || grips[subkey.Keygrip] {
			return errors.New("worker requires distinct v4 subkey fingerprints and keygrips")
		}
		fingerprints[subkey.Fingerprint], grips[subkey.Keygrip] = true, true
	}
	return nil
}

type listedKey struct {
	kind, usage, availability string
	Subkey
}

func parseListing(data []byte) ([]listedKey, error) {
	var keys []listedKey
	invalid := errors.New("unexpected GnuPG secret key listing")
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		switch fields[0] {
		case "sec", "ssb":
			if len(fields) < 15 || strings.Contains("redi", fields[1]) || strings.Contains(fields[11], "D") {
				return nil, invalid
			}
			keys = append(keys, listedKey{kind: fields[0], usage: fields[11], availability: fields[14]})
		case "fpr", "grp":
			if len(keys) == 0 || len(fields) < 10 || !hexID(fields[9]) {
				return nil, invalid
			}
			key := &keys[len(keys)-1]
			if fields[0] == "fpr" && key.Fingerprint == "" {
				key.Fingerprint = fields[9]
			} else if fields[0] == "grp" && key.Keygrip == "" {
				key.Keygrip = fields[9]
			} else {
				return nil, invalid
			}
		case "pub", "sub":
			return nil, invalid
		}
	}
	return keys, nil
}

func (w *Worker) verifyIdentity(ctx context.Context) error {
	listing, err := w.gpg(ctx, "inspect imported subkeys", nil,
		"--with-colons", "--with-keygrip", "--with-subkey-fingerprint", "--list-secret-keys")
	if err != nil {
		return err
	}
	keys, err := parseListing(listing)
	if err != nil {
		return err
	}
	if len(keys) != 4 || keys[0].kind != "sec" || keys[0].availability != "#" ||
		keys[0].Fingerprint != w.Identity.PrimaryFingerprint || !strings.Contains(keys[0].usage, "c") {
		return errors.New("imported primary must be the pinned offline certification key")
	}
	roles := w.Identity.byRole()
	for _, key := range keys[1:] {
		expected, ok := roles[key.usage]
		if !ok || key.kind != "ssb" || key.availability != "+" || key.Subkey != expected {
			return errors.New("imported subkey does not match the pinned role, fingerprint, and keygrip")
		}
		delete(roles, key.usage)
	}
	if err := w.verifyProtection(ctx); err != nil {
		return err
	}
	public, err := w.gpg(ctx, "export SSH identity", nil, "--export-ssh-key", w.Identity.Authentication.Fingerprint+"!")
	if err != nil {
		return err
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(public)
	if err != nil || len(options) != 0 || len(rest) != 0 || !bytes.Equal(key.Marshal(), w.Identity.SSHPublicKey.Marshal()) {
		return errors.New("imported SSH key does not match the pinned public key")
	}
	return nil
}

func (w *Worker) verifyProtection(ctx context.Context) error {
	data, err := w.assuan(ctx, w.controlSocket(), "KEYINFO --list")
	if err != nil {
		return err
	}
	protected := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 8 && fields[0] == "S" && fields[1] == "KEYINFO" {
			protected[fields[2]] = fields[3] == "D" && fields[7] == "P"
		}
	}
	if len(protected) != 3 || !protected[w.Identity.Authentication.Keygrip] ||
		!protected[w.Identity.Signing.Keygrip] || !protected[w.Identity.Encryption.Keygrip] {
		return errors.New("agent must contain only the three pinned passphrase-protected software keys")
	}
	return nil
}
