package main

// RPR2 repository catalog builder.
//
// The byte format mirrors OS-Core's scripts/rinpkg_publish.py and the kernel
// admission rules in src/kernel/fs/package_repository.h:
//   - 136-byte RPR2 header, then page descriptors, entries, dependency records
//   - entries are 384 bytes, dependency records 128 bytes
//   - the catalog is signed with the repository root RSA key; the signature is
//     an RDS1 envelope (48-byte header + RSA-PKCS#1 v1.5 / SHA-256 signature)
//   - the root identity is SHA-256 of the PKCS#1 DER public key
//   - validity window must not exceed 7 days

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	rpr2Magic       = 0x32525052 // "RPR2"
	rpr2Version     = 2
	rpr2HeaderSize  = 136
	rprEntrySize    = 384
	rprDepSize      = 128
	rprPageDescSize = 48
	rprPageMax      = 64
	rprMaxPages     = 16
	rprMaxEntries   = 1024
	rds1Magic       = 0x31534452 // "RDS1"
	rprTypeData     = 3
	rprFlagSystem   = 1
	catalogValidity = 7 * 24 * time.Hour
)

type CatalogEntry struct {
	Name                string
	Version             string
	Path                string // relative to the catalog directory
	Size                uint64
	SHA256              [32]byte
	PublisherID         [32]byte
	PublisherGeneration uint32
	Dependencies        [][]byte // raw 128-byte RDEP records
	PackageType         uint16
	Flags               uint32
}

func parseVersion(v string) ([4]uint64, error) {
	var out [4]uint64
	parts := strings.Split(v, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return out, fmt.Errorf("version %q is not canonical", v)
	}
	for i, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			return out, fmt.Errorf("version %q is not canonical", v)
		}
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return out, fmt.Errorf("version %q is not canonical", v)
		}
		out[i] = n
	}
	return out, nil
}

func versionLess(a, b string) bool {
	va, ea := parseVersion(a)
	vb, eb := parseVersion(b)
	if ea != nil || eb != nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if va[i] != vb[i] {
			return va[i] < vb[i]
		}
	}
	return false
}

func fixedText(value string, capacity int) ([]byte, error) {
	for _, r := range value {
		if r > 0x7f {
			return nil, fmt.Errorf("value %q must be ASCII", value)
		}
	}
	if len(value) == 0 || len(value) >= capacity || strings.ContainsRune(value, 0) {
		return nil, fmt.Errorf("value %q is outside its bounded field", value)
	}
	out := make([]byte, capacity)
	copy(out, value)
	return out, nil
}

// RootKey owns the repository signing key.
type RootKey struct {
	Private *rsa.PrivateKey
	DER     []byte // PKCS#1 public key DER
	ID      [32]byte
}

func (k *RootKey) Fingerprint() string { return hex.EncodeToString(k.ID[:]) }

func LoadOrCreateRootKey(dir string) (*RootKey, error) {
	privPath := filepath.Join(dir, "root-key.pem")
	pubPath := filepath.Join(dir, "root-key.der")
	if raw, err := os.ReadFile(privPath); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, errors.New("root-key.pem is not PEM")
		}
		priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			// Try PKCS#8.
			anyKey, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err2 != nil {
				return nil, err
			}
			var ok bool
			priv, ok = anyKey.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("root key is not RSA")
			}
		}
		der := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
		if saved, err := os.ReadFile(pubPath); err == nil && !bytes.Equal(saved, der) {
			return nil, errors.New("root-key.der does not match root-key.pem")
		}
		return &RootKey{Private: priv, DER: der, ID: sha256.Sum256(der)}, nil
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(privPath, pemBytes, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(pubPath, der, 0o644); err != nil {
		return nil, err
	}
	return &RootKey{Private: priv, DER: der, ID: sha256.Sum256(der)}, nil
}

func signatureRegion(content []byte, key *RootKey) ([]byte, error) {
	digest := sha256.Sum256(content)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key.Private, crypto.SHA256, digest[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 48+len(sig))
	var hdr [48]byte
	binary.LittleEndian.PutUint32(hdr[0:], rds1Magic)
	binary.LittleEndian.PutUint16(hdr[4:], 1)  // version
	binary.LittleEndian.PutUint16(hdr[6:], 48) // header size
	binary.LittleEndian.PutUint16(hdr[8:], 1)  // algorithm: RSA-PKCS#1 SHA-256
	binary.LittleEndian.PutUint16(hdr[10:], uint16(len(sig)))
	copy(hdr[12:44], key.ID[:])
	out = append(out, hdr[:]...)
	out = append(out, sig...)
	return out, nil
}

// BuildCatalog produces a complete signed RPR2 catalog image.
func BuildCatalog(repositoryID string, key *RootKey, sequence uint64,
	entries []CatalogEntry, now time.Time) ([]byte, error) {
	repoID, err := hex.DecodeString(repositoryID)
	if err != nil || len(repoID) != 32 {
		return nil, errors.New("repository id must be 32 bytes of hex")
	}
	if sequence == 0 {
		return nil, errors.New("sequence must be positive")
	}
	if len(entries) == 0 || len(entries) > rprMaxEntries {
		return nil, errors.New("catalog entry count out of range")
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		return versionLess(entries[i].Version, entries[j].Version)
	})
	for i := 1; i < len(entries); i++ {
		if entries[i-1].Name == entries[i].Name &&
			!versionLess(entries[i-1].Version, entries[i].Version) &&
			!versionLess(entries[i].Version, entries[i-1].Version) {
			return nil, fmt.Errorf("duplicate package %s version %s",
				entries[i].Name, entries[i].Version)
		}
	}

	var depBlob bytes.Buffer
	entriesBlob := make([]byte, 0, len(entries)*rprEntrySize)
	for _, e := range entries {
		depIndex := depBlob.Len() / rprDepSize
		for _, dep := range e.Dependencies {
			if len(dep) != rprDepSize {
				return nil, errors.New("dependency record must be 128 bytes")
			}
			depBlob.Write(dep)
		}
		name, err := fixedText(e.Name, 64)
		if err != nil {
			return nil, err
		}
		version, err := fixedText(e.Version, 32)
		if err != nil {
			return nil, err
		}
		path, err := fixedText(e.Path, 192)
		if err != nil {
			return nil, err
		}
		rec := make([]byte, rprEntrySize)
		copy(rec[0:64], name)
		copy(rec[64:96], version)
		copy(rec[96:288], path)
		binary.LittleEndian.PutUint64(rec[288:], e.Size)
		copy(rec[296:328], e.SHA256[:])
		copy(rec[328:360], e.PublisherID[:])
		binary.LittleEndian.PutUint32(rec[360:], e.PublisherGeneration)
		binary.LittleEndian.PutUint32(rec[364:], uint32(depIndex))
		binary.LittleEndian.PutUint16(rec[368:], uint16(len(e.Dependencies)))
		binary.LittleEndian.PutUint16(rec[370:], e.PackageType)
		binary.LittleEndian.PutUint32(rec[372:], e.Flags)
		entriesBlob = append(entriesBlob, rec...)
	}
	depCount := depBlob.Len() / rprDepSize

	pageCount := (len(entries) + rprPageMax - 1) / rprPageMax
	if pageCount == 0 || pageCount > rprMaxPages {
		return nil, errors.New("page count out of range")
	}
	var descriptors bytes.Buffer
	expectedDep := 0
	for p := 0; p < pageCount; p++ {
		first := p * rprPageMax
		count := rprPageMax
		if first+count > len(entries) {
			count = len(entries) - first
		}
		pageDeps := 0
		for i := first; i < first+count; i++ {
			pageDeps += len(entries[i].Dependencies)
		}
		var prefix [16]byte
		binary.LittleEndian.PutUint32(prefix[0:], uint32(first))
		binary.LittleEndian.PutUint32(prefix[4:], uint32(count))
		binary.LittleEndian.PutUint32(prefix[8:], uint32(expectedDep))
		binary.LittleEndian.PutUint32(prefix[12:], uint32(pageDeps))
		h := sha256.New()
		h.Write([]byte("RPR2PAGE"))
		h.Write(prefix[:])
		h.Write(entriesBlob[first*rprEntrySize : (first+count)*rprEntrySize])
		h.Write(depBlob.Bytes()[expectedDep*rprDepSize : (expectedDep+pageDeps)*rprDepSize])
		descriptors.Write(prefix[:])
		descriptors.Write(h.Sum(nil))
		expectedDep += pageDeps
	}
	if expectedDep != depCount {
		return nil, errors.New("dependency coverage incomplete")
	}

	probe, err := signatureRegion(nil, key)
	if err != nil {
		return nil, err
	}
	signatureOffset := rpr2HeaderSize + descriptors.Len() + len(entriesBlob) + depBlob.Len()
	validFrom := now.Unix()
	expires := now.Add(catalogValidity).Unix()

	header := make([]byte, rpr2HeaderSize)
	binary.LittleEndian.PutUint32(header[0:], rpr2Magic)
	binary.LittleEndian.PutUint16(header[4:], rpr2Version)
	binary.LittleEndian.PutUint16(header[6:], rpr2HeaderSize)
	binary.LittleEndian.PutUint32(header[8:], uint32(len(entries)))
	binary.LittleEndian.PutUint32(header[12:], rprEntrySize)
	binary.LittleEndian.PutUint32(header[16:], uint32(depCount))
	binary.LittleEndian.PutUint32(header[20:], rprDepSize)
	binary.LittleEndian.PutUint64(header[24:], sequence)
	binary.LittleEndian.PutUint64(header[32:], uint64(validFrom))
	binary.LittleEndian.PutUint64(header[40:], uint64(expires))
	binary.LittleEndian.PutUint64(header[48:], uint64(signatureOffset))
	binary.LittleEndian.PutUint32(header[56:], uint32(len(probe)))
	// header[60:64] reserved
	copy(header[64:96], repoID)
	copy(header[96:128], key.ID[:])
	binary.LittleEndian.PutUint32(header[128:], uint32(pageCount))
	binary.LittleEndian.PutUint32(header[132:], rprPageDescSize)

	var content bytes.Buffer
	content.Write(header)
	content.Write(descriptors.Bytes())
	content.Write(entriesBlob)
	content.Write(depBlob.Bytes())
	signature, err := signatureRegion(content.Bytes(), key)
	if err != nil {
		return nil, err
	}
	if len(signature) != len(probe) {
		return nil, errors.New("signature size changed")
	}
	return append(content.Bytes(), signature...), nil
}

// PublishCatalog rebuilds and atomically replaces catalogs/stable.rpr,
// advancing the persisted sequence. Old catalogs are kept under
// catalogs/stable.rpr.history/ like OS-Core's rinpkg_publish.py.
func PublishCatalog(dataDir string, store *Store, key *RootKey,
	entries []CatalogEntry, now time.Time) (uint64, error) {
	var newSeq uint64
	err := store.withState(func(st *State) error {
		newSeq = st.Sequence + 1
		image, err := BuildCatalog(st.RepositoryID, key, newSeq, entries, now)
		if err != nil {
			return err
		}
		catDir := filepath.Join(dataDir, "catalogs")
		if err := os.MkdirAll(catDir, 0o755); err != nil {
			return err
		}
		target := filepath.Join(catDir, "stable.rpr")
		if old, err := os.ReadFile(target); err == nil && st.Sequence > 0 {
			histDir := target + ".history"
			if err := os.MkdirAll(histDir, 0o755); err == nil {
				name := fmt.Sprintf("%020d.rpr", st.Sequence)
				_ = os.WriteFile(filepath.Join(histDir, name), old, 0o644)
			}
		}
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, image, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, target); err != nil {
			return err
		}
		st.Sequence = newSeq
		return nil
	})
	return newSeq, err
}
