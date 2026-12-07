package pqpake

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestPinnedSources(t *testing.T) {
	var manifest struct {
		Revision string `json:"revision"`
		Commit   string `json:"reference_commit"`
		Files    map[string]struct {
			URL    string `json:"url"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	loadJSON(t, "spec/sources.json", &manifest)
	if manifest.Revision != Revision || manifest.Commit != "1d8cc01e56dfe3d92a6d768aaa720a4615bb305f" {
		t.Fatal("protocol revision changed")
	}
	for file, source := range manifest.Files {
		b, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		hash := sha256.Sum256(b)
		if hex.EncodeToString(hash[:]) != source.SHA256 {
			t.Errorf("%s differs from pinned source %s", file, source.URL)
		}
	}
	for _, file := range []string{"spec/" + Revision + ".txt", "spec/draft-irtf-cfrg-cpace-21.txt", "spec/draft-irtf-cfrg-kemeleon-02.txt", "testdata/ml-bua-skem.json", "testdata/oquake-mlbuaskem1024.json", "testdata/cpaceoquake-x25519-mlbuaskem1024.json", "testdata/cpace.json"} {
		if _, ok := manifest.Files[file]; !ok {
			t.Errorf("missing source pin for %s", file)
		}
	}
}

// Check all five configuration identifiers and domain tags against §9,
// including the suites without published end-to-end vectors.
func TestConfigurationsMatchArchivedDraft(t *testing.T) {
	doc, err := os.ReadFile("spec/" + Revision + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	sections := strings.Split(string(doc), "*  Identifier: ")
	tags := make(map[string]string)
	re := regexp.MustCompile(`DST:\s*([0-9a-f]{64})`)
	for _, section := range sections[1:] {
		name := strings.Fields(section)[0]
		if match := re.FindStringSubmatch(section); match != nil {
			tags[name] = match[1]
		}
	}
	for _, suite := range allSuites {
		c, err := suite.config()
		if err != nil {
			t.Fatal(err)
		}
		if tags[c.name] != hex.EncodeToString(c.dst) {
			t.Errorf("%s does not match the draft configuration", c.name)
		}
	}
}
