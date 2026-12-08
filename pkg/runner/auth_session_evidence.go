package runner

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
)

const (
	loginCaptureVersion = 1
	maxLoginFactors     = 8
	loginComplete       = "complete"
	loginMissing        = "missing"
	loginMalformed      = "malformed"
	loginUnsupported    = "unsupported"
	loginPartial        = "partial"
)

var (
	loginIntegerPattern       = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	loginSubmethodPattern     = regexp.MustCompile(`^[A-Za-z0-9@._-]{1,64}$`)
	loginFingerprintPattern   = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	loginCertificateIDPattern = regexp.MustCompile(`^[ -~]{1,256}$`)
)

// sessionLoginEvidence holds only validated fields for storage and delivery.
type sessionLoginEvidence struct {
	Factors []sessionLoginFactor `json:"factors,omitempty"`
	Capture *sessionLoginCapture `json:"capture,omitempty"`
}

type sessionLoginCapture struct {
	// Version is Alpamon's record version. A newer PAM version is stored as
	// version 1 with status unsupported.
	Version int    `json:"v"`
	Status  string `json:"status"`
}

type sessionLoginFactor struct {
	Method                 string `json:"method"`
	Submethod              string `json:"submethod,omitempty"`
	Fingerprint            string `json:"fingerprint,omitempty"`
	CertificateFingerprint string `json:"certificate_fingerprint,omitempty"`
	CertificateID          string `json:"certificate_id,omitempty"`
	CAFingerprint          string `json:"ca_fingerprint,omitempty"`
}

func decodeSessionLoginEvidence(service string, frame []byte) sessionLoginEvidence {
	fields := loginObjectFields(frame, "capture", "factors")
	if fields == nil {
		return sessionLoginEvidence{Capture: &sessionLoginCapture{Version: loginCaptureVersion, Status: loginMalformed}}
	}
	rawCapture := fields["capture"]
	if len(rawCapture) == 0 {
		return sessionLoginEvidence{}
	}
	status := loginCaptureStatus(service, rawCapture)
	evidence := sessionLoginEvidence{Capture: &sessionLoginCapture{Version: loginCaptureVersion, Status: status}}
	if status != loginComplete && status != loginPartial {
		return evidence
	}

	var rawSteps []json.RawMessage
	if err := json.Unmarshal(fields["factors"], &rawSteps); err != nil {
		evidence.Capture.Status = loginMalformed
		return evidence
	}

	for _, raw := range rawSteps {
		if len(evidence.Factors) == maxLoginFactors {
			evidence.Capture.Status = loginPartial
			break
		}
		factor, intact := sanitizeSessionLoginFactor(raw)
		if !intact {
			evidence.Capture.Status = loginPartial
		}
		if factor.Method != "" {
			evidence.Factors = append(evidence.Factors, factor)
		}
	}
	if len(evidence.Factors) == 0 {
		evidence.Capture.Status = loginMalformed
	}
	return evidence
}

func loginCaptureStatus(service string, raw json.RawMessage) string {
	fields := loginObjectFields(raw)
	version := fields["v"]
	if !loginIntegerPattern.Match(version) {
		return loginMalformed
	}
	if string(version) != strconv.Itoa(loginCaptureVersion) {
		return loginUnsupported
	}
	var status string
	if err := json.Unmarshal(fields["status"], &status); err != nil {
		return loginMalformed
	}
	switch status {
	case loginComplete, loginMissing, loginMalformed, loginUnsupported, loginPartial:
		if service != "sshd" {
			return loginUnsupported
		}
		return status
	default:
		return loginMalformed
	}
}

// loginObjectFields rejects duplicates of the listed keys, or of any key when none are listed.
func loginObjectFields(raw []byte, uniqueKeys ...string) map[string]json.RawMessage {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil
		}
		if _, duplicate := fields[name]; duplicate && (len(uniqueKeys) == 0 || slices.Contains(uniqueKeys, name)) {
			return nil
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil
		}
		fields[name] = value
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return nil
	}
	return fields
}

func sanitizeSessionLoginFactor(raw json.RawMessage) (sessionLoginFactor, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return sessionLoginFactor{}, false
	}
	var factor sessionLoginFactor
	if err := json.Unmarshal(fields["method"], &factor.Method); err != nil {
		return sessionLoginFactor{}, false
	}
	read := func(name string, value *string, pattern *regexp.Regexp) bool {
		raw := fields[name]
		delete(fields, name)
		return json.Unmarshal(raw, value) == nil && pattern.MatchString(*value)
	}
	intact := true
	switch factor.Method {
	case "publickey":
		if !read("submethod", &factor.Submethod, loginSubmethodPattern) ||
			!read("fingerprint", &factor.Fingerprint, loginFingerprintPattern) {
			return sessionLoginFactor{}, false
		}
	case "certificate":
		if !read("submethod", &factor.Submethod, loginSubmethodPattern) ||
			!read("certificate_fingerprint", &factor.CertificateFingerprint, loginFingerprintPattern) ||
			!read("ca_fingerprint", &factor.CAFingerprint, loginFingerprintPattern) {
			return sessionLoginFactor{}, false
		}
		if rawID, ok := fields["certificate_id"]; ok {
			delete(fields, "certificate_id")
			var id *string
			if err := json.Unmarshal(rawID, &id); err != nil || id == nil {
				intact = false
			} else if *id != "" {
				intact = loginCertificateIDPattern.MatchString(*id)
				if intact {
					factor.CertificateID = *id
				}
			}
		}
	case "password", "keyboard-interactive":
		if _, ok := fields["submethod"]; ok && !read("submethod", &factor.Submethod, loginSubmethodPattern) {
			factor.Submethod = ""
			intact = false
		}
	case "hostbased", "other":
	default:
		return sessionLoginFactor{}, false
	}
	for _, name := range [...]string{"submethod", "fingerprint", "certificate_fingerprint", "ca_fingerprint", "certificate_id"} {
		if _, ok := fields[name]; ok {
			return factor, false
		}
	}
	return factor, intact
}
