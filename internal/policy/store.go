// Package policy owns the single-server approval database and PIN verifier.
package policy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

var (
	accounts  = []byte("accounts-v1")
	errDenied = errors.New("authentication denied")
	errLive   = errors.New("stop the SSH server before changing approvals or PINs")
)

type attempts struct {
	Failures int
	Until    time.Time
}

func (a *attempts) locked(now time.Time) bool {
	if !a.Until.IsZero() && !now.Before(a.Until) {
		*a = attempts{}
	}
	return !a.Until.IsZero()
}

func (a *attempts) fail(now time.Time, limit int) {
	a.Failures++
	if a.Failures >= limit {
		a.Until = now.Add(15 * time.Minute)
	}
}

type account struct {
	Salt     []byte
	Verifier []byte
	Retries  attempts
	Devices  map[string]*attempts
}

type Store struct {
	db     *bolt.DB
	pepper [32]byte
	now    func() time.Time

	admin    sync.Mutex
	gate     *sshgate.Server
	approved []sshgate.Device
}

// Open expects an operator-owned directory and a separate random secret.
func Open(path string, pepper [32]byte) (*Store, error) {
	if pepper == [32]byte{} {
		return nil, errors.New("missing PIN pepper")
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, pepper: pepper, now: time.Now}
	err = db.Update(func(tx *bolt.Tx) error {
		meta, err := tx.CreateBucketIfNotExists([]byte("metadata"))
		if err != nil {
			return err
		}
		key := []byte("pepper-check")
		check := hmac.New(sha256.New, s.pepper[:])
		check.Write([]byte("signer/pepper-check/v1"))
		if tx.Bucket(accounts) != nil {
			if !hmac.Equal(meta.Get(key), check.Sum(nil)) {
				return errors.New("PIN pepper does not match the database")
			}
			return nil
		}
		if _, err := tx.CreateBucket(accounts); err != nil {
			return err
		}
		return meta.Put(key, check.Sum(nil))
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	s.admin.Lock()
	defer s.admin.Unlock()
	for _, id := range s.approved {
		s.gate.Revoke(id)
	}
	return s.db.Close()
}

func (s *Store) verifier(pin string, salt []byte) []byte {
	// RFC 9106's memory-constrained profile. Only the keyed tag is stored.
	hash := argon2.IDKey([]byte(pin), salt, 3, 64*1024, 4, 32)
	defer clear(hash)
	mac := hmac.New(sha256.New, s.pepper[:])
	mac.Write([]byte("signer/pin/v1"))
	mac.Write(hash)
	return mac.Sum(nil)
}

func validPIN(pin string) bool {
	if len(pin) < 6 || len(pin) > 12 {
		return false
	}
	for _, c := range pin {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func decode(data []byte) (*account, error) {
	var a account
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, err
	}
	if len(a.Salt) != 16 || len(a.Verifier) != sha256.Size || a.Devices == nil {
		return nil, errors.New("invalid PIN record")
	}
	for fp, d := range a.Devices {
		if fp == "" || d == nil {
			return nil, errors.New("invalid device record")
		}
	}
	return &a, nil
}

func (s *Store) update(user string, create bool, edit func(*account) error) error {
	if user == "" {
		return errors.New("missing username")
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(accounts)
		a := &account{Devices: make(map[string]*attempts)}
		if data := b.Get([]byte(user)); data != nil {
			var err error
			if a, err = decode(data); err != nil {
				return err
			}
		} else if !create {
			return errDenied
		}
		if err := edit(a); err != nil {
			return err
		}
		data, err := json.Marshal(a)
		if err != nil {
			return err
		}
		return b.Put([]byte(user), data)
	})
}

// SetPIN creates an account without approvals or resets an existing PIN.
func (s *Store) SetPIN(user, pin string) error {
	s.admin.Lock()
	defer s.admin.Unlock()
	if s.gate != nil {
		return errLive
	}
	if !validPIN(pin) {
		return errors.New("PIN must contain 6 to 12 digits")
	}
	return s.update(user, true, func(a *account) error {
		a.Salt = make([]byte, 16)
		if _, err := rand.Read(a.Salt); err != nil {
			return err
		}
		a.Verifier = s.verifier(pin, a.Salt)
		a.Retries = attempts{}
		for fp := range a.Devices {
			a.Devices[fp] = &attempts{}
		}
		return nil
	})
}

func (s *Store) Approve(user string, key ssh.PublicKey) error {
	s.admin.Lock()
	defer s.admin.Unlock()
	if s.gate != nil {
		return errLive
	}
	if key == nil {
		return errors.New("missing transport key")
	}
	return s.update(user, false, func(a *account) error {
		fp := ssh.FingerprintSHA256(key)
		if a.Devices[fp] == nil {
			a.Devices[fp] = &attempts{}
		}
		return nil
	})
}

func (s *Store) Revoke(id sshgate.Device) error {
	s.admin.Lock()
	defer s.admin.Unlock()
	if s.gate != nil {
		// Cut off live access even if durable storage has failed.
		s.gate.Revoke(id)
	}
	return s.update(id.User, false, func(a *account) error {
		if a.Devices[id.Fingerprint] == nil {
			return errors.New("device is not approved for this user")
		}
		delete(a.Devices, id.Fingerprint)
		return nil
	})
}

func (s *Store) verify(ctx context.Context, id sshgate.Device, pin string) error {
	var accepted bool
	// A single writer bounds Argon2 memory and serializes competing guesses.
	err := s.update(id.User, false, func(a *account) error {
		now := s.now()
		d := a.Devices[id.Fingerprint]
		if ctx.Err() != nil || d == nil || d.locked(now) || a.Retries.locked(now) {
			return errDenied
		}
		if validPIN(pin) && hmac.Equal(a.Verifier, s.verifier(pin, a.Salt)) {
			accepted = true
			a.Retries = attempts{}
			*d = attempts{}
			return nil
		}
		d.fail(now, 5)
		a.Retries.fail(now, 10)
		// Returning an error here would roll back the failed attempt.
		return nil
	})
	if err != nil || !accepted || ctx.Err() != nil {
		return errDenied
	}
	return nil
}

func (s *Store) Devices() ([]sshgate.Device, error) {
	var ids []sshgate.Device
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(accounts).ForEach(func(user, data []byte) error {
			a, err := decode(data)
			if err != nil {
				return err
			}
			for fp := range a.Devices {
				ids = append(ids, sshgate.Device{User: string(user), Fingerprint: fp})
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(ids, func(a, b sshgate.Device) int {
		if a.User != b.User {
			return strings.Compare(a.User, b.User)
		}
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})
	return ids, nil
}

// Bind freezes additions for this server. Revoke remains available online.
func (s *Store) Bind(host ssh.Signer, lifetime time.Duration, serve sshgate.ServeAgent) (*sshgate.Server, error) {
	s.admin.Lock()
	defer s.admin.Unlock()
	if s.gate != nil {
		return nil, errLive
	}
	ids, err := s.Devices()
	if err != nil {
		return nil, err
	}
	gate, err := sshgate.New(host, lifetime, ids, s.verify, serve)
	if err != nil {
		return nil, err
	}
	s.gate, s.approved = gate, ids
	return gate, nil
}
