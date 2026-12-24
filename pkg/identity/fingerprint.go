package identity

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alpacax/alpamon/v2/pkg/cloud"
	"github.com/google/uuid"
)

const maxFingerprintSize = 1024

// Fingerprint is the workspace-scoped v1 fingerprint. An empty digest means
// the corresponding observation was unavailable.
type Fingerprint struct {
	Version   int    `json:"v"`
	Platform  string `json:"platform"`
	Firmware  string `json:"firmware,omitempty"`
	OSInstall string `json:"os_install,omitempty"`
	Cloud     string `json:"cloud,omitempty"`
	MAC       string `json:"mac,omitempty"`
	// Evidence is never part of what is sent.
	Evidence Evidence `json:"-"`
}

func (f *Fingerprint) UnmarshalJSON(data []byte) error {
	if len(data) > maxFingerprintSize {
		return errors.New("fingerprint exceeds 1 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("invalid fingerprint object")
	}
	var value Fingerprint
	stringsByKey := map[string]*string{
		"platform": &value.Platform, "firmware": &value.Firmware, "os_install": &value.OSInstall,
		"cloud": &value.Cloud, "mac": &value.MAC,
	}
	seen := make(map[string]bool, 6)
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return errors.New("invalid or duplicate fingerprint field")
		}
		seen[key] = true
		if key == "v" {
			if err := dec.Decode(&value.Version); err != nil || value.Version != 1 {
				return errors.New("invalid fingerprint version")
			}
			continue
		}
		dst, ok := stringsByKey[key]
		if !ok || dec.Decode(dst) != nil || *dst == "" {
			return errors.New("invalid fingerprint field")
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return errors.New("invalid fingerprint object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after fingerprint")
	}
	if _, err := value.transcriptFields(); err != nil {
		return err
	}
	*f = value
	return nil
}

// Header encodes the validated fingerprint for the identity HTTP header.
func (f Fingerprint) Header() (string, error) {
	if _, err := f.transcriptFields(); err != nil {
		return "", err
	}
	data, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func (f Fingerprint) transcriptFields() ([][]byte, error) {
	if f.Version != 1 || (f.Platform != "linux" && f.Platform != "windows" && f.Platform != "darwin") {
		return nil, errors.New("unsupported fingerprint version or platform")
	}
	fields := make([][]byte, 5)
	fields[0] = []byte(f.Platform)
	for i, value := range []string{f.Firmware, f.OSInstall, f.Cloud, f.MAC} {
		if value == "" {
			continue
		}
		digest, err := decodeBase64(value, sha256.Size)
		if err != nil {
			return nil, errors.New("invalid fingerprint digest")
		}
		fields[i+1] = digest
	}
	return fields, nil
}

// CollectFingerprint samples the host at the caller's proof boundary.
// skipCloud carries the caller's existing metadata-probe policy.
func CollectFingerprint(ctx context.Context, salt []byte, skipCloud bool) (Fingerprint, error) {
	if len(salt) != sha256.Size {
		return Fingerprint{}, errors.New("invalid fingerprint salt")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	firmware, osInstall := platformIdentifiers(ctx)
	return Fingerprint{
		Version:   1,
		Platform:  runtime.GOOS,
		Firmware:  fingerprintDigest(salt, "firmware", canonicalFirmware(firmware)),
		OSInstall: fingerprintDigest(salt, "os_install", canonicalOSInstall(runtime.GOOS, osInstall)),
		Cloud:     fingerprintDigest(salt, "cloud", cloudObservation(ctx, skipCloud)),
		MAC:       fingerprintDigest(salt, "mac", primaryMAC()),
		Evidence:  collectEvidence(),
	}, nil
}

// SameHost compares two fingerprints from one workspace. Without known, the
// observations do not tell whether they come from one host. An equal firmware or cloud
// ID is enough, so it compares machines, and not the containers on one machine.
func SameHost(a, b Fingerprint) (same, known bool) {
	matched, strong := false, false
	for _, pair := range [][2]string{{a.Firmware, b.Firmware}, {a.Cloud, b.Cloud}} {
		strong = strong || pair[0] != "" || pair[1] != ""
		if pair[0] == "" || pair[1] == "" {
			continue
		}
		if pair[0] != pair[1] {
			return false, true
		}
		matched = true
	}
	switch {
	case matched:
		return true, true
	case strong, a.OSInstall == "", b.OSInstall == "":
		return false, false
	}
	if a.OSInstall != b.OSInstall {
		return false, true
	}
	// A copied disk has the same OS installation.
	same = a.Evidence.sameHost(b.Evidence)
	return same, same
}

func cloudObservation(ctx context.Context, skipCloud bool) []byte {
	if skipCloud {
		return nil
	}
	provider, metadata, _ := cloud.Detect(ctx, cloud.DefaultProviders())
	if provider == nil || metadata == nil {
		return nil
	}
	var tuple []string
	switch provider.Name() {
	case cloud.ProviderAWS:
		tuple = []string{provider.Name(), metadata.AccountID, metadata.Region, metadata.InstanceID}
	case cloud.ProviderGCP:
		tuple = []string{provider.Name(), metadata.AccountID, metadata.AvailabilityZone, metadata.InstanceID}
	case cloud.ProviderAzure:
		tuple = []string{provider.Name(), metadata.AccountID, metadata.InstanceID}
	}
	return canonicalCloud(tuple)
}

func canonicalFirmware(value string) []byte {
	id := observationUUID(trimASCII(value))
	placeholder := uuid.UUID{0x03, 0x00, 0x02, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08, 0x00, 0x09}
	if bytes.Equal(id, placeholder[:]) {
		return nil
	}
	return id
}

func canonicalOSInstall(platform, value string) []byte {
	value = trimASCII(value)
	switch platform {
	case "windows":
		return observationUUID(value)
	case "linux":
		id, err := hex.DecodeString(value)
		if err == nil && len(id) == 16 && !sentinelIdentifier(id) {
			return id
		}
	}
	return nil
}

func observationUUID(value string) []byte {
	switch len(value) {
	case 38:
		if value[0] != '{' || value[37] != '}' {
			return nil
		}
		value = value[1:37]
	case 32, 36:
	default:
		return nil
	}
	id, err := uuid.Parse(value)
	if err != nil || sentinelIdentifier(id[:]) {
		return nil
	}
	return id[:]
}

func sentinelIdentifier(value []byte) bool {
	var combined, common byte = 0, 0xff
	for _, b := range value {
		combined |= b
		common &= b
	}
	return combined == 0 || common == 0xff
}

func usableMAC(value net.HardwareAddr) bool {
	return len(value) == 6 && value[0]&1 == 0 && !sentinelIdentifier(value)
}

func canonicalCloud(tuple []string) []byte {
	if len(tuple) < 3 {
		return nil
	}
	parts := make([][]byte, len(tuple))
	for i, value := range tuple {
		value = trimASCII(value)
		if value == "" || len(value) > 65535 || !utf8.ValidString(value) {
			return nil
		}
		parts[i] = []byte(value)
	}
	switch string(parts[0]) {
	case "aws":
		if len(parts) != 4 {
			return nil
		}
		parts[3] = []byte(strings.ToLower(string(parts[3])))
	case "gcp":
		if len(parts) != 4 || strings.Trim(string(parts[3]), "0123456789") != "" {
			return nil
		}
		parts[3] = bytes.TrimLeft(parts[3], "0")
		if len(parts[3]) == 0 {
			parts[3] = []byte("0")
		}
	case "azure":
		if len(parts) != 3 {
			return nil
		}
		for i := 1; i < len(parts); i++ {
			parts[i] = observationUUID(string(parts[i]))
			if len(parts[i]) == 0 {
				return nil
			}
		}
	default:
		return nil
	}
	var result []byte
	for _, part := range parts {
		result = binary.BigEndian.AppendUint16(result, uint16(len(part)))
		result = append(result, part...)
	}
	return result
}

func trimASCII(value string) string { return strings.Trim(value, " \t\n\r\f\v") }

func fingerprintDigest(salt []byte, dimension string, observation []byte) string {
	if len(observation) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte("alpamon/host/v1\x00" + dimension + "\x00"))
	mac.Write(observation)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// SameInstallation is SameHost for what belongs to one installation. Containers on one
// machine share its firmware, so when the OS installations differ, it is unknown
// whether a host that looks the same is the same. When they are equal, or one is
// missing, SameHost decides alone, so two containers on one machine can compare as
// the same.
func SameInstallation(a, b Fingerprint) (same, known bool) {
	if a.OSInstall == "" || b.OSInstall == "" || a.OSInstall == b.OSInstall {
		return SameHost(a, b)
	}
	a.OSInstall, b.OSInstall = "", ""
	same, known = SameHost(a, b)
	return false, known && !same
}

// Recognizable reports whether a later fingerprint of this host can match this one.
func (f Fingerprint) Recognizable() bool {
	_, known := SameInstallation(f, f)
	return known
}
