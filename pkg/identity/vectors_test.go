package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFingerprintAndProofVectors(t *testing.T) {
	t.Run("fingerprint", func(t *testing.T) {
		var fixture struct {
			Salt  string
			Cases []struct {
				Name, Dimension, Platform, Value string
				Tuple                            []string
				Expected                         *struct {
					CanonicalHex string `json:"canonical_hex"`
					Digest       string
				}
			}
		}
		readVector(t, "fingerprint", &fixture)
		salt, err := base64.RawURLEncoding.DecodeString(fixture.Salt)
		require.NoError(t, err)
		for _, tc := range fixture.Cases {
			t.Run(tc.Name, func(t *testing.T) {
				var got []byte
				switch tc.Dimension {
				case "firmware":
					got = canonicalFirmware(tc.Value)
				case "os_install":
					got = canonicalOSInstall(tc.Platform, tc.Value)
				case "cloud":
					got = canonicalCloud(tc.Tuple)
				case "mac":
					mac, err := net.ParseMAC(tc.Value)
					require.NoError(t, err)
					if usableMAC(mac) {
						got = mac
					}
				default:
					t.Fatalf("unknown fingerprint dimension %q", tc.Dimension)
				}
				if tc.Expected == nil {
					assert.Empty(t, got)
					return
				}
				assert.Equal(t, tc.Expected.CanonicalHex, hex.EncodeToString(got))
				assert.Equal(t, tc.Expected.Digest, fingerprintDigest(salt, tc.Dimension, got))
			})
		}
	})
	t.Run("proof", func(t *testing.T) {
		var fixture struct {
			Seed      string `json:"ed25519_seed"`
			PublicKey string `json:"public_key"`
			Cases     []struct {
				Name, Purpose, Method, Path, Nonce string
				WorkspaceID                        string `json:"workspace_id"`
				SubjectID                          string `json:"subject_id"`
				ChallengeID                        string `json:"challenge_id"`
				Firmware, Cloud, MAC, Platform     string
				OSInstall                          string `json:"os_install"`
				RegistrationBody                   string `json:"registration_body"`
				Message, Signature                 string
				Valid                              bool
			}
		}
		readVector(t, "proof", &fixture)
		seed, err := base64.RawURLEncoding.DecodeString(fixture.Seed)
		require.NoError(t, err)
		key := ed25519.NewKeyFromSeed(seed)
		require.Equal(t, fixture.PublicKey, base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
		for _, tc := range fixture.Cases {
			t.Run(tc.Name, func(t *testing.T) {
				proof := Proof{
					Purpose: tc.Purpose, WorkspaceID: tc.WorkspaceID, SubjectID: tc.SubjectID,
					ChallengeID: tc.ChallengeID, Nonce: tc.Nonce, Method: tc.Method, Path: tc.Path,
					RegistrationBody: []byte(tc.RegistrationBody),
					Fingerprint: Fingerprint{Version: 1, Platform: tc.Platform, Firmware: tc.Firmware,
						OSInstall: tc.OSInstall, Cloud: tc.Cloud, MAC: tc.MAC},
				}
				message, err := proof.Transcript(key.Public().(ed25519.PublicKey))
				require.NoError(t, err)
				if tc.Message != "" {
					assert.Equal(t, tc.Message, base64.RawURLEncoding.EncodeToString(message))
				}
				signature, err := base64.RawURLEncoding.DecodeString(tc.Signature)
				require.NoError(t, err)
				assert.Equal(t, tc.Valid, ed25519.Verify(key.Public().(ed25519.PublicKey), message, signature))
				if tc.Valid {
					signed, err := proof.Sign(key)
					require.NoError(t, err)
					assert.Equal(t, tc.Signature, signed)
				}
			})
		}
	})
	t.Run("key-only challenge", func(t *testing.T) {
		var fixture struct {
			PublicKey string `json:"public_key"`
			Cases     []struct {
				ChallengeIssuance
				Name, Message, Signature, Expected string
			}
		}
		readVector(t, "challenge_issuance", &fixture)
		key, err := decodeBase64(fixture.PublicKey, ed25519.PublicKeySize)
		require.NoError(t, err)
		for _, tc := range fixture.Cases {
			t.Run(tc.Name, func(t *testing.T) {
				message, err := tc.Transcript()
				if tc.Expected == "unsupported_purpose" {
					require.Error(t, err)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, tc.Message, base64.RawURLEncoding.EncodeToString(message))
				signature, err := decodeBase64(tc.Signature, ed25519.SignatureSize)
				require.NoError(t, err)
				assert.Equal(t, tc.Expected == "accept", ed25519.Verify(key, message, signature))
			})
		}
	})
	t.Run("enrollment", func(t *testing.T) {
		var fixture struct {
			Body, Public, Signature string
			Fields                  []string
		}
		readVector(t, "enrollment", &fixture)
		fields := make([][]byte, len(fixture.Fields))
		for i, field := range fixture.Fields {
			raw, err := hex.DecodeString(field)
			require.NoError(t, err)
			fields[i] = raw
		}
		id := func(raw []byte) string {
			value, err := uuid.FromBytes(raw)
			require.NoError(t, err)
			return value.String()
		}
		var body registrationBody
		require.NoError(t, json.Unmarshal([]byte(fixture.Body), &body))
		assert.Equal(t, id(fields[3]), body.Attempt)
		proof := Proof{
			Purpose: "register", WorkspaceID: id(fields[2]), SubjectID: body.Attempt, ChallengeID: id(fields[4]),
			Nonce: base64.RawURLEncoding.EncodeToString(fields[5]), Method: "POST", Path: "/api/servers/servers/register/",
			Fingerprint: body.Fingerprint, RegistrationBody: []byte(fixture.Body),
		}
		key, err := decodeBase64(fixture.Public, ed25519.PublicKeySize)
		require.NoError(t, err)
		want, err := lengthPrefixed(fields...)
		require.NoError(t, err)
		message, err := proof.Transcript(key)
		require.NoError(t, err)
		assert.Equal(t, want, message)
		signature, err := decodeBase64(fixture.Signature, ed25519.SignatureSize)
		require.NoError(t, err)
		assert.True(t, ed25519.Verify(key, message, signature))
	})
	t.Run("prospective secret commitment", func(t *testing.T) {
		var fixture struct {
			Secret struct {
				RawHex      string `json:"raw_hex"`
				Text        string
				ClientNonce string `json:"client_nonce"`
			} `json:"prospective_secret"`
		}
		readVector(t, "handoff", &fixture)
		raw, err := hex.DecodeString(fixture.Secret.RawHex)
		require.NoError(t, err)
		secret := base64.RawURLEncoding.EncodeToString(raw)
		assert.True(t, secret == fixture.Secret.Text)
		assert.Equal(t, fixture.Secret.ClientNonce, secretCommitment([]byte(secret)))
	})
}

func readVector(t *testing.T, name string, destination any) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, destination))
}

func TestGenerationWireRange(t *testing.T) {
	for _, value := range []string{`"1"`, `"9223372036854775807"`, `"9223372036854775808"`, `"18446744073709551615"`} {
		var generation Generation
		require.NoError(t, json.Unmarshal([]byte(value), &generation))
		wire, err := json.Marshal(generation)
		require.NoError(t, err)
		assert.JSONEq(t, value, string(wire))
	}
	for _, value := range []string{`"18446744073709551616"`, `"0"`, `"01"`, `"+1"`, `" 1"`, `1`, `null`} {
		var generation Generation
		assert.Error(t, json.Unmarshal([]byte(value), &generation), value)
	}
}
