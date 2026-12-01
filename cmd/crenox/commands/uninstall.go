package commands

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

func NewUninstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Completely remove Crenox binary, hooks, and configuration",
		Long: `Completely remove Crenox, its Git pre-commit hooks, and global configurations from your system.
This command performs:
  1. Unsetting the global git config 'core.hooksPath' if it was configured for Crenox.
  2. Deleting the 'crenox' executable binary from your system PATH.
  3. Removing the configuration and data folder located at '~/.config/crenox'.
  4. Deleting local Crenox pre-commit hooks in the current repository.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println("Uninstalling Crenox...")

			// a) Unset global hooks path only if configured for Crenox
			if out, err := exec.Command("git", "config", "--global", "--get", "core.hooksPath").Output(); err == nil {
				hooksPath := strings.TrimSpace(string(out))
				if isCrenoxHooksPath(hooksPath) {
					if err := exec.Command("git", "config", "--global", "--unset", "core.hooksPath").Run(); err != nil {
						fmt.Fprintf(os.Stderr, "Warning: failed to unset global git core.hooksPath: %v\n", err)
					}
				} else if hooksPath != "" {
					fmt.Fprintf(os.Stderr, "Skipping global core.hooksPath %q (not managed by Crenox).\n", hooksPath)
				}
			}

			// Check if binary is managed by a package manager
			var pmName, pmCmd string
			exePath, err := os.Executable()
			if err == nil {
				// Ensure absolute path
				absPath, err := filepath.EvalSymlinks(exePath)
				if err == nil {
					exePath = absPath
				}
				pmName, pmCmd = isManagedByPackageManager(exePath)
			}

			// b) Remove the binary itself
			removedBin := false
			if pmName != "" {
				fmt.Printf("[WARNING] Crenox is managed by the %s package manager.\n", pmName)
				fmt.Printf("   To uninstall the binary cleanly, please run:\n")
				fmt.Printf("       \033[1;36m%s\033[0m\n\n", pmCmd)
				removedBin = true // skipped because managed
			} else if exePath != "" {
				if err := os.Remove(exePath); err == nil {
					removedBin = true
					fmt.Printf("Removed binary: %s\n", exePath)
				} else if !os.IsNotExist(err) {
					fmt.Fprintf(os.Stderr, "Warning: failed to remove binary %q: %v\n", exePath, err)
				}
			}

			if !removedBin {
				fmt.Printf("Could not automatically remove the crenox binary. You may need to remove it manually from your PATH.\n")
			}

			// c) Remove global hooks directory
			homeDir, err := os.UserHomeDir()
			if err == nil {
				crenoxDir := filepath.Join(homeDir, ".config", "crenox")
				if err := os.RemoveAll(crenoxDir); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to remove %q: %v\n", crenoxDir, err)
				}
			}

			// d) Remove local pre-commit hook only if it is a Crenox hook
			localHookPath := ".git/hooks/pre-commit"
			if hooksDir, err := resolveGitHooksDir("."); err == nil {
				localHookPath = filepath.Join(hooksDir, "pre-commit")
			}
			if data, err := os.ReadFile(localHookPath); err == nil {
				if isCrenoxHook(data) {
					if err := os.Remove(localHookPath); err != nil && !os.IsNotExist(err) {
						fmt.Fprintf(os.Stderr, "Warning: failed to remove local pre-commit hook %q: %v\n", localHookPath, err)
					} else {
						fmt.Printf("Removed local hook: %s\n", localHookPath)
					}
				} else {
					fmt.Fprintf(os.Stderr, "Skipping %q (not a Crenox hook).\n", localHookPath)
				}
			} else if !os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "Warning: cannot inspect local hook %q: %v\n", localHookPath, err)
			}

			fmt.Println("Crenox hooks and configurations have been successfully removed.")
			return nil
		},
	}
}

func isCrenoxHooksPath(hooksPath string) bool {
	if hooksPath == "" {
		return false
	}
	if strings.Contains(hooksPath, "crenox") {
		return true
	}
	if data, err := os.ReadFile(filepath.Join(hooksPath, "pre-commit")); err == nil {
		return isCrenoxHook(data)
	}
	return false
}

func isManagedByPackageManager(exePath string) (string, string) {
	// 1. Check dpkg/apt (Debian, Ubuntu, Termux)
	if _, err := exec.LookPath("dpkg"); err == nil {
		cmd := exec.Command("dpkg", "-S", exePath)
		if err := cmd.Run(); err == nil {
			if _, err := exec.LookPath("pkg"); err == nil {
				return "pkg", "pkg uninstall crenox"
			}
			return "dpkg/apt", "sudo apt remove crenox"
		}
	}

	// 2. Check Homebrew (macOS / Linux), verifying exePath belongs to Homebrew's prefix
	if _, err := exec.LookPath("brew"); err == nil {
		if out, err := exec.Command("brew", "--prefix").Output(); err == nil {
			prefix := strings.TrimSpace(string(out))
			if resolvedPrefix, err := filepath.EvalSymlinks(prefix); err == nil {
				prefix = resolvedPrefix
			}
			if prefix != "" && (strings.HasPrefix(exePath, prefix+string(filepath.Separator)) || strings.Contains(exePath, string(filepath.Separator)+"Cellar"+string(filepath.Separator)+"crenox"+string(filepath.Separator))) {
				if err := exec.Command("brew", "list", "crenox").Run(); err == nil {
					return "Homebrew", "brew uninstall crenox"
				}
			}
		}
	}

	// 3. Check Pacman (Arch Linux)
	if _, err := exec.LookPath("pacman"); err == nil {
		cmd := exec.Command("pacman", "-Qo", exePath)
		if err := cmd.Run(); err == nil {
			return "pacman", "sudo pacman -R crenox"
		}
	}

	// 4. Check RPM (Fedora, RHEL, CentOS)
	if _, err := exec.LookPath("rpm"); err == nil {
		cmd := exec.Command("rpm", "-qf", exePath)
		if err := cmd.Run(); err == nil {
			return "rpm", "sudo dnf remove crenox"
		}
	}

	return "", ""
}
