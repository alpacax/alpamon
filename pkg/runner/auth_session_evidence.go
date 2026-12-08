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
	loginCertificateIDPattern = regexp.MustCompile(`^[ -~]{0,256}$`)
)

// sessionLoginEvidence is shared by session_event, the outbox, and the HTTP payload.
type sessionLoginEvidence struct {
	Factors []sessionLoginFactor `json:"factors,omitempty"`
	Capture *sessionLoginCapture `json:"capture,omitempty"`
}

type sessionLoginCapture struct {
	Version int    `json:"v"`
	Status  string `json:"status"`
}

type sessionLoginFactor struct {
	Method                 string  `json:"method"`
	Submethod              string  `json:"submethod,omitempty"`
	Fingerprint            string  `json:"fingerprint,omitempty"`
	CertificateFingerprint string  `json:"certificate_fingerprint,omitempty"`
	CertificateID          *string `json:"certificate_id,omitempty"`
	CAFingerprint          string  `json:"ca_fingerprint,omitempty"`
}

func decodeSessionLoginEvidence(service string, rawCapture, rawFactors json.RawMessage) sessionLoginEvidence {
	if len(rawCapture) == 0 {
		return sessionLoginEvidence{}
	}
	status := loginCaptureStatus(service, rawCapture)
	evidence := sessionLoginEvidence{Capture: &sessionLoginCapture{Version: loginCaptureVersion, Status: status}}
	if (status != loginComplete && status != loginPartial) || len(rawFactors) == 0 {
		return evidence
	}

	var rawSteps []json.RawMessage
	if err := json.Unmarshal(rawFactors, &rawSteps); err != nil || rawSteps == nil {
		evidence.Capture.Status = loginPartial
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
	var factor sessionLoginFactor
	entry := struct {
		*sessionLoginFactor
		CertificateID json.RawMessage `json:"certificate_id"`
	}{sessionLoginFactor: &factor}
	err := json.Unmarshal(raw, &entry)

	switch factor.Method {
	case "hostbased":
		methodOnly := sessionLoginFactor{Method: factor.Method}
		return methodOnly, err == nil && factor == methodOnly && len(entry.CertificateID) == 0
	case "publickey", "certificate", "password", "keyboard-interactive", "other":
	default:
		return sessionLoginFactor{}, false
	}
	if err != nil || factor.Submethod != "" && !loginSubmethodPattern.MatchString(factor.Submethod) {
		return sessionLoginFactor{}, false
	}
	for _, fingerprint := range []string{factor.Fingerprint, factor.CertificateFingerprint, factor.CAFingerprint} {
		if fingerprint != "" && !loginFingerprintPattern.MatchString(fingerprint) {
			return sessionLoginFactor{}, false
		}
	}
	if len(entry.CertificateID) != 0 {
		var id *string
		if err := json.Unmarshal(entry.CertificateID, &id); err != nil || id == nil || !loginCertificateIDPattern.MatchString(*id) {
			return factor, false
		}
		factor.CertificateID = id
	}
	return factor, true
}
