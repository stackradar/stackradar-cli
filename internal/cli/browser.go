package cli

import (
	"os/exec"
	"runtime"
)

// openBrowser opens target in the default browser without waiting for it.
func openBrowser(target string) error {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.Command("open", target)
	case "windows":
		command = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		command = exec.Command("xdg-open", target)
	}

	if err := command.Start(); err != nil {
		return err
	}
	go func() {
		_ = command.Wait()
	}()

	return nil
}
