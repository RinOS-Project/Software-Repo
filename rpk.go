package main

// .rpk package inspection and signature verification.
//
// Mirrors the checks OS-Core's scripts/rinpkg_build.py (parse_package_image,
// verify_signature) and scripts/rinpkg_publish.py (read_dependencies) apply
// before a package may be published: only signed packages are accepted, the
// header and per-file CRC32s must match, entries must tile the payload
// exactly, and the trailing RDS1 envelope must verify against the registered
// publisher key (or the repository root key as fallback).

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"sort"
	"strings"
)

const (
	pkgMagic            = 0x474B5052 // "RPKG"
	pkgHeaderSize       = 256
	pkgEntrySize        = 224
	pkgVersionUnsigned  = 1
	pkgVersionSigned    = 2
	pkgVersionPublisher = 3
	pkgVersionProd      = 4
	pkgFlagSigned       = 1
	pkgMaxFiles         = 96
	rdepMagic           = 0x50454452 // "RDEP"
)

type RpkInfo struct {
	FormatVersion       uint16
	PackageType         uint16
	PackageID           string
	Version             string
	DisplayName         string
	PublisherID         [32]byte
	PublisherGeneration uint32
	FileSHA256          [32]byte // SHA-256 of the complete .rpk image
	Dependencies        [][]byte // raw 128-byte RDEP records
}

func fixedString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func parseRDEP(payload []byte) ([][]byte, error) {
	if len(payload) < 32 {
		return nil, errors.New("dependency manifest is truncated")
	}
	magic := binary.LittleEndian.Uint32(payload[0:])
	version := binary.LittleEndian.Uint16(payload[4:])
	headerSize := binary.LittleEndian.Uint16(payload[6:])
	count := binary.LittleEndian.Uint32(payload[8:])
	entrySize := binary.LittleEndian.Uint32(payload[12:])
	checksum := binary.LittleEndian.Uint32(payload[16:])
	if magic != rdepMagic || version != 1 || headerSize != 32 || entrySize != 128 ||
		count > 8 || len(payload) != 32+int(count)*128 {
		return nil, errors.New("dependency manifest layout is invalid")
	}
	checked := append([]byte{}, payload...)
	binary.LittleEndian.PutUint32(checked[16:], 0)
	if crc32.ChecksumIEEE(checked) != checksum {
		return nil, errors.New("dependency manifest checksum is invalid")
	}
	var out [][]byte
	var previous []byte
	for i := 0; i < int(count); i++ {
		record := payload[32+i*128 : 32+(i+1)*128]
		name := record[:64]
		if idx := bytes.IndexByte(name, 0); idx >= 0 {
			name = name[:idx]
		}
		if len(name) == 0 || (previous != nil && bytes.Compare(name, previous) <= 0) {
			return nil, errors.New("dependency manifest is not strictly sorted")
		}
		cp := append([]byte{}, record...)
		out = append(out, cp)
		previous = name
	}
	return out, nil
}

// ParseRpk validates a complete .rpk image and extracts catalog metadata.
// publishers maps a publisher key ID (hex SHA-256 of PKCS#1 DER) to its DER;
// rootDER is used when the package's publisher is the repository root itself
// or when the envelope names the root key.
func ParseRpk(image []byte, rootDER []byte, publishers map[string][]byte) (*RpkInfo, error) {
	if len(image) < pkgHeaderSize {
		return nil, errors.New("package is shorter than its header")
	}
	header := image[:pkgHeaderSize]
	if binary.LittleEndian.Uint32(header[0:]) != pkgMagic {
		return nil, errors.New("package magic is invalid")
	}
	formatVersion := binary.LittleEndian.Uint16(header[4:])
	packageType := binary.LittleEndian.Uint16(header[6:])
	if formatVersion == pkgVersionUnsigned {
		return nil, errors.New("unsigned packages cannot be published")
	}
	if formatVersion != pkgVersionSigned && formatVersion != pkgVersionPublisher &&
		formatVersion != pkgVersionProd {
		return nil, errors.New("package format version is invalid")
	}
	if packageType > 3 {
		return nil, errors.New("package type is invalid")
	}
	fileCount := binary.LittleEndian.Uint32(header[168:])
	totalSize := binary.LittleEndian.Uint32(header[172:])
	flags := binary.LittleEndian.Uint32(header[176:])
	storedCRC := binary.LittleEndian.Uint32(header[180:])
	checkedHeader := append([]byte{}, header...)
	binary.LittleEndian.PutUint32(checkedHeader[180:], 0)
	if crc32.ChecksumIEEE(checkedHeader) != storedCRC {
		return nil, errors.New("package header checksum is invalid")
	}
	if fileCount == 0 || fileCount > pkgMaxFiles {
		return nil, errors.New("package file count is out of range")
	}
	for _, b := range header[236:] {
		if b != 0 {
			return nil, errors.New("package header reserved bytes are invalid")
		}
	}
	dataOffset := pkgHeaderSize + int(fileCount)*pkgEntrySize
	if dataOffset > len(image) {
		return nil, errors.New("package entry table is truncated")
	}
	type entry struct {
		path     string
		offset   uint32
		size     uint32
		metadata bool
	}
	var entries []entry
	seen := map[string]bool{}
	type span struct{ start, end uint32 }
	var spans []span
	maxEnd := uint32(0)
	var depPayload []byte
	hasIdentity, hasManifest := false, false
	for i := 0; i < int(fileCount); i++ {
		e := image[pkgHeaderSize+i*pkgEntrySize : pkgHeaderSize+(i+1)*pkgEntrySize]
		rawPath := e[:192]
		path := fixedString(rawPath)
		if path == "" || strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
			return nil, fmt.Errorf("package entry %d path is invalid", i)
		}
		offset := binary.LittleEndian.Uint32(e[192:])
		size := binary.LittleEndian.Uint32(e[196:])
		crc := binary.LittleEndian.Uint32(e[200:])
		entryFlags := binary.LittleEndian.Uint16(e[204:])
		for _, b := range e[206:] {
			if b != 0 {
				return nil, errors.New("package entry metadata is invalid")
			}
		}
		if entryFlags > 1 {
			return nil, errors.New("package entry flags are invalid")
		}
		metadata := entryFlags == 1
		if strings.HasPrefix(path, ".rinpkg/") && !metadata {
			return nil, errors.New("non-metadata entry uses the reserved path")
		}
		if seen[path] {
			return nil, errors.New("package contains duplicate paths")
		}
		seen[path] = true
		end := offset + size
		if end > totalSize || dataOffset+int(end) > len(image) {
			return nil, errors.New("package entry exceeds the payload")
		}
		content := image[dataOffset+int(offset) : dataOffset+int(end)]
		if crc32.ChecksumIEEE(content) != crc {
			return nil, fmt.Errorf("package entry %d checksum is invalid", i)
		}
		if size > 0 {
			for _, s := range spans {
				if offset < s.end && s.start < end {
					return nil, errors.New("package entries overlap")
				}
			}
			spans = append(spans, span{offset, end})
		}
		if end > maxEnd {
			maxEnd = end
		}
		if metadata && path == ".rinpkg/file-identities.rfim" {
			hasIdentity = true
		}
		if metadata && path == ".rinpkg/manifest.rman" {
			hasManifest = true
		}
		if metadata && path == ".rinpkg/dependencies.rdep" {
			depPayload = append([]byte{}, content...)
		}
		entries = append(entries, entry{path, offset, size, metadata})
	}
	if maxEnd != totalSize {
		return nil, errors.New("package payload has a hole or trailing bytes")
	}
	if formatVersion == pkgVersionProd && (!hasIdentity || !hasManifest) {
		return nil, errors.New("production package evidence is incomplete")
	}
	signatureOffset := binary.LittleEndian.Uint64(header[184:])
	signatureSize := binary.LittleEndian.Uint32(header[192:])
	if flags != pkgFlagSigned || signatureOffset != uint64(dataOffset+int(totalSize)) ||
		signatureOffset+uint64(signatureSize) != uint64(len(image)) {
		return nil, errors.New("signed package layout is invalid")
	}
	var publisherID [32]byte
	copy(publisherID[:], header[200:232])
	generation := binary.LittleEndian.Uint32(header[232:])
	if formatVersion >= pkgVersionPublisher {
		zero := true
		for _, b := range header[200:232] {
			if b != 0 {
				zero = false
			}
		}
		if generation == 0 || zero {
			return nil, errors.New("publisher identity is invalid")
		}
	}

	// RDS1 envelope + RSA verification.
	if signatureSize < 48 {
		return nil, errors.New("signature envelope is truncated")
	}
	envelope := image[signatureOffset : signatureOffset+48]
	if binary.LittleEndian.Uint32(envelope[0:]) != rds1Magic ||
		binary.LittleEndian.Uint16(envelope[4:]) != 1 ||
		binary.LittleEndian.Uint16(envelope[6:]) != 48 ||
		binary.LittleEndian.Uint16(envelope[8:]) != 1 {
		return nil, errors.New("signature envelope is invalid")
	}
	rsaSize := int(binary.LittleEndian.Uint16(envelope[10:]))
	if rsaSize+48 != int(signatureSize) {
		return nil, errors.New("signature size is invalid")
	}
	keyID := hex.EncodeToString(envelope[12:44])
	der, ok := publishers[keyID]
	if !ok && keyID == hex.EncodeToString(func() []byte { h := sha256.Sum256(rootDER); return h[:] }()) {
		der, ok = rootDER, true
	}
	if !ok {
		return nil, fmt.Errorf("no public key registered for publisher %s", keyID)
	}
	pubAny, err := x509.ParsePKCS1PublicKey(der)
	if err != nil {
		parsed, err2 := x509.ParsePKIXPublicKey(der)
		if err2 != nil {
			return nil, errors.New("registered publisher key is not a valid RSA public key")
		}
		var ok2 bool
		pubAny, ok2 = parsed.(*rsa.PublicKey)
		if !ok2 {
			return nil, errors.New("registered publisher key is not RSA")
		}
	}
	digest := sha256.Sum256(image[:signatureOffset])
	sig := image[signatureOffset+48 : signatureOffset+uint64(signatureSize)]
	if err := rsa.VerifyPKCS1v15(pubAny, crypto.SHA256, digest[:], sig); err != nil {
		return nil, errors.New("package signature verification failed")
	}

	// A v2 root-signed package carries no publisher identity in its header;
	// the RDS1 envelope names the signer, so adopt that identity (with
	// generation 1) for the catalog entry, which requires both fields.
	if formatVersion == pkgVersionSigned {
		zero := true
		for _, b := range publisherID {
			if b != 0 {
				zero = false
			}
		}
		if zero {
			keyBytes, err := hex.DecodeString(keyID)
			if err != nil || len(keyBytes) != 32 {
				return nil, errors.New("signature envelope key id is invalid")
			}
			copy(publisherID[:], keyBytes)
		}
		if generation == 0 {
			generation = 1
		}
	}

	var deps [][]byte
	if depPayload != nil {
		deps, err = parseRDEP(depPayload)
		if err != nil {
			return nil, err
		}
	}
	info := &RpkInfo{
		FormatVersion:       formatVersion,
		PackageType:         packageType,
		PackageID:           fixedString(header[8:72]),
		Version:             fixedString(header[72:104]),
		DisplayName:         fixedString(header[104:168]),
		PublisherID:         publisherID,
		PublisherGeneration: generation,
		FileSHA256:          sha256.Sum256(image),
		Dependencies:        deps,
	}
	if info.PackageID == "" || info.Version == "" {
		return nil, errors.New("package id or version is empty")
	}
	if _, err := parseVersion(info.Version); err != nil {
		return nil, err
	}
	_ = sort.Strings // (entries are validated in place; no sort needed)
	return info, nil
}
