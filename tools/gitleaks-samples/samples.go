// Package utils: this file is added to a copy of the gitleaks source by
// scripts/gitleaks-samples.sh. It writes the example texts that gitleaks checks
// its own rules with into the folder SAMPLES_DIR.
package utils

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/detect"
)

var written int

func Validate(rule config.Rule, truePositives []string, falsePositives []string) *config.Rule {
	validated := validate(rule, truePositives, falsePositives)
	detector := createSingleRuleDetector(validated)
	for _, text := range truePositives {
		write("found", "text.txt", text)
		writeJoined(detector, text)
	}
	for _, text := range falsePositives {
		write("kept", "text.txt", text)
	}
	return validated
}

func ValidateWithPaths(rule config.Rule, truePositives map[string]string, falsePositives map[string]string) *config.Rule {
	for path, text := range truePositives {
		write("found", path, text)
	}
	for path, text := range falsePositives {
		write("kept", path, text)
	}
	return validateWithPaths(rule, truePositives, falsePositives)
}

// writeJoined puts Korean, Japanese and invalid bytes right next to the value.
func writeJoined(detector *detect.Detector, text string) {
	for _, finding := range detector.DetectString(text) {
		if len(finding.Tags) > 0 || finding.Secret == "" {
			continue
		}
		for kind, around := range map[string][2]string{
			"korean": {"값", "을"}, "japanese": {"値", "です"}, "bytes": {"\xff", "\xfe"},
		} {
			joined := around[0] + finding.Secret + around[1]
			write(kind, "text.txt", strings.Replace(text, finding.Secret, joined, 1))
		}
		return
	}
}

func write(kind string, path string, text string) {
	written++
	path = filepath.Join(os.Getenv("SAMPLES_DIR"), kind, fmt.Sprintf("%05d", written), filepath.Clean("/"+path))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		panic(err)
	}
}
