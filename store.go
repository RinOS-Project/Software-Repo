package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ---------- password hashing: PBKDF2-HMAC-SHA256 (stdlib-only) ----------

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		var blockIndex [4]byte
		binary.BigEndian.PutUint32(blockIndex[:], uint32(block))
		prf.Write(blockIndex[:])
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

const passwordIterations = 210000

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, passwordIterations, 32)
	buf := append(append([]byte{}, salt...), dk...)
	return base64.StdEncoding.EncodeToString(buf), nil
}

func checkPassword(stored, password string) bool {
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil || len(raw) != 48 {
		return false
	}
	dk := pbkdf2SHA256([]byte(password), raw[:16], passwordIterations, 32)
	return subtle.ConstantTimeCompare(dk, raw[16:]) == 1
}

// ---------- persistent state ----------

type User struct {
	Name      string    `json:"name"`
	PassHash  string    `json:"pass_hash"`
	Role      string    `json:"role"` // "admin" or "publisher"
	CreatedAt time.Time `json:"created_at"`
}

type PackageRecord struct {
	Name                string    `json:"name"`
	Version             string    `json:"version"`
	DisplayName         string    `json:"display_name"`
	FileName            string    `json:"file_name"` // stored under data/packages/
	Size                int64     `json:"size"`
	SHA256              string    `json:"sha256"`       // hex, of the whole .rpk file
	PublisherID         string    `json:"publisher_id"` // hex, 32 bytes
	PublisherGeneration uint32    `json:"publisher_generation"`
	PackageType         uint16    `json:"package_type"`
	Dependencies        []string  `json:"dependencies"` // base64 of each 128-byte RDEP record
	UploadedBy          string    `json:"uploaded_by"`
	UploadedAt          time.Time `json:"uploaded_at"`
}

type PublisherKey struct {
	KeyID string `json:"key_id"` // hex sha256 of DER
	Name  string `json:"name"`
	DER   string `json:"der"` // base64 PKCS#1 public key DER
}

type State struct {
	Users        []User          `json:"users"`
	Packages     []PackageRecord `json:"packages"`
	Publishers   []PublisherKey  `json:"publishers"`
	RepositoryID string          `json:"repository_id"` // hex, 32 bytes
	Sequence     uint64          `json:"sequence"`
}

type Store struct {
	mu       sync.Mutex
	dir      string
	state    State
	sessions map[string]*Session
}

type Session struct {
	User      string
	Role      string
	CSRF      string
	ExpiresAt time.Time
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, n*2)
	for _, v := range b {
		out = append(out, hexdigits[v>>4], hexdigits[v&0xf])
	}
	return string(out), nil
}

func OpenStore(dir string) (*Store, error) {
	s := &Store{dir: dir, sessions: map[string]*Session{}}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err == nil {
		if err := json.Unmarshal(raw, &s.state); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.state.RepositoryID == "" {
		id, err := randomHex(32)
		if err != nil {
			return nil, err
		}
		s.state.RepositoryID = id
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(&s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "state.json.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, "state.json"))
}

// withState runs fn under the store lock and persists on success.
func (s *Store) withState(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.state); err != nil {
		return err
	}
	return s.saveLocked()
}

func (s *Store) snapshot() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.state
	out.Users = append([]User{}, s.state.Users...)
	out.Packages = append([]PackageRecord{}, s.state.Packages...)
	out.Publishers = append([]PublisherKey{}, s.state.Publishers...)
	return out
}

func (s *Store) findUser(name string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.state.Users {
		if u.Name == name {
			return u, true
		}
	}
	return User{}, false
}

func (s *Store) userCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.state.Users)
}

// ---------- sessions (in-memory) ----------

func (s *Store) newSession(user User) (string, *Session, error) {
	token, err := randomHex(32)
	if err != nil {
		return "", nil, err
	}
	csrf, err := randomHex(16)
	if err != nil {
		return "", nil, err
	}
	sess := &Session{User: user.Name, Role: user.Role, CSRF: csrf,
		ExpiresAt: time.Now().Add(24 * time.Hour)}
	s.mu.Lock()
	s.sessions[token] = sess
	s.mu.Unlock()
	return token, sess, nil
}

func (s *Store) session(token string) (*Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[token]
	if !ok || time.Now().After(sess.ExpiresAt) {
		if ok {
			delete(s.sessions, token)
		}
		return nil, false
	}
	return sess, true
}

func (s *Store) dropSession(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}
