package ui

import "github.com/k6nfmm7dbr-commits/fwx/internal/safety"

// isSSHPort delegates to the safety package's detection.
func isSSHPort(port int) bool {
	return safety.IsSSHPort(port)
}

func sshWarning(port int) string {
	return safety.SSHWarningMessage(port)
}
