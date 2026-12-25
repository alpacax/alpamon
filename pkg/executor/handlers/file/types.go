package file

type transferType string

const (
	download transferType = "download"
	upload   transferType = "upload"
)

// commandStat represents the file transfer status payload
type commandStat struct {
	Success bool         `json:"success"`
	Message string       `json:"message"`
	Type    transferType `json:"type"`

	// Only a transfer in parts that succeeded sends the rest. The whole-file
	// digest is what the agent read of a file it sent, and what it received of
	// one it installed.
	CommandID      string `json:"command_id,omitempty"`
	Size           int64  `json:"size,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	ObservedSHA256 string `json:"observed_sha256,omitempty"`
	PartsSHA256    string `json:"parts_sha256,omitempty"`
}

func (s *commandStat) addParts(commandID string, report *partsReport) {
	s.CommandID, s.Size, s.PartsSHA256 = commandID, report.size, report.partsSHA256
	if s.Type == download {
		s.ExpectedSHA256 = report.sha256
	} else {
		s.ObservedSHA256 = report.sha256
	}
}

// FileData contains data for file operations
type FileData struct {
	Username       string     `json:"username"`
	Groupname      string     `json:"groupname"`
	Paths          []string   `json:"paths,omitempty"`   // For upload
	Files          []FileInfo `json:"files,omitempty"`   // For batch download
	Path           string     `json:"path,omitempty"`    // Single file path
	Content        []byte     `json:"content,omitempty"` // File content for download
	Type           string     `json:"type,omitempty"`    // File type
	AllowOverwrite bool       `json:"allow_overwrite,omitempty"`
	AllowUnzip     bool       `json:"allow_unzip,omitempty"`
	URL            string     `json:"url,omitempty"`
}

// FileInfo contains information about a file for batch operations
type FileInfo struct {
	Username       string `json:"username"`
	Groupname      string `json:"groupname"`
	Path           string `json:"path"`
	Type           string `json:"type"`
	Content        []byte `json:"content"`
	AllowOverwrite bool   `json:"allow_overwrite"`
	AllowUnzip     bool   `json:"allow_unzip"`
	URL            string `json:"url"`
}
