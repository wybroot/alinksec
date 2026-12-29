package main

import (
	"strings"
	"testing"
)

func TestReadInstallToken(t *testing.T) {
	for _, input := range []string{"", "\n", "  \n", "bad code", "REENROLL-example", strings.Repeat("a", 65), strings.Repeat("a", 1024)} {
		if _, err := readInstallToken(strings.NewReader(input)); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
	for _, input := range []string{"sample", "sample\r\n", "sample\nother"} {
		if v, err := readInstallToken(strings.NewReader(input)); err != nil || v != "sample" {
			t.Fatal("expected a single line")
		}
	}
	for _, args := range [][]string{{"--token-stdin", "--token", "sample"}, {"--resume", "--token", "sample"}, {}} {
		if cmdInstall(append([]string{"--server", "example.test:9443", "--ca-file", "ca.crt", "--workdir", t.TempDir()}, args...)) == nil {
			t.Fatal("invalid flags accepted")
		}
	}
}
