package common

import (
	"errors"
	"strings"
)

// SingleStartDirectArgs uses the direct executor's tokenization and rejects
// operator sequences that the legacy handler would split into multiple starts.
func SingleStartDirectArgs(line string) ([]string, error) {
	args := strings.Fields(line)
	if len(args) == 0 {
		return nil, errors.New("empty direct command")
	}
	for _, arg := range args {
		switch arg {
		case "&&", "||", ";":
			return nil, errors.New("direct command requires exactly one execution")
		}
	}
	return args, nil
}
