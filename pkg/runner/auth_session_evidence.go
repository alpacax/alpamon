package runner

import (
	"encoding/json"
	"regexp"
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

func decodeSessionLoginEvidence(service string, rawCapture, rawFactors json.RawMessage) sessionLoginEvidence {
	if len(rawCapture) == 0 {
		return sessionLoginEvidence{}
	}
	status := loginCaptureStatus(service, rawCapture)
	evidence := sessionLoginEvidence{Capture: &sessionLoginCapture{Version: loginCaptureVersion, Status: status}}
	if status != loginComplete && status != loginPartial {
		return evidence
	}

	var rawSteps []json.RawMessage
	if err := json.Unmarshal(rawFactors, &rawSteps); err != nil {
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
	if service != "sshd" {
		return loginUnsupported
	}
	var capture struct {
		Version json.RawMessage `json:"v"`
		Status  json.RawMessage `json:"status"`
	}
	if err := json.Unmarshal(raw, &capture); err != nil || len(capture.Version) == 0 {
		return loginMalformed
	}
	var version int
	if err := json.Unmarshal(capture.Version, &version); err != nil || version != loginCaptureVersion {
		return loginUnsupported
	}
	var status string
	if err := json.Unmarshal(capture.Status, &status); err != nil {
		return loginMalformed
	}
	switch status {
	case loginComplete, loginMissing, loginMalformed, loginUnsupported, loginPartial:
		return status
	default:
		return loginMalformed
	}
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
			return sessionLoginFactor{}, false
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
