//go:build browserlab

package sshtransport

import (
	"golang.org/x/crypto/ssh"
	"testing"
)

func browserFixtureOptions(t *testing.T, host, user ssh.Signer) fixtureOptions {
	options := linuxShellOptions(t, host, user)
	options.unwatched = true
	return options
}
