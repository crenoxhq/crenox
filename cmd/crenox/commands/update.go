package commands

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/crenoxhq/crenox/v2/internal/updater"
	"github.com/crenoxhq/crenox/v2/pkg/version"
)

var hex64Regex = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

type releaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type releaseInfo struct {
	TagName    string         `json:"tag_name"`
	Prerelease bool           `json:"prerelease"`
	Assets     []releaseAsset `json:"assets"`
}

func NewUpdateCmd() *cobra.Command {
	var (
		allowBeta  bool
		skipVerify bool
	)
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Update Crenox to the latest stable version over-the-air",
		Long: `Check GitHub Releases for the latest version of Crenox and automatically update the active binary.
This command performs:
  1. Automatic detection of your operating system and CPU architecture.
  2. Querying the GitHub Releases API for the latest release tag.
  3. Downloading the binary and verifying its cryptographic SHA-256 checksum.
  4. Atomically replacing the active 'crenox' executable without service disruption.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println("Updating Crenox to the latest version...")

			// 1. Detect environment
			goos := runtime.GOOS
			goarch := runtime.GOARCH

			// On Android/Termux, the binary may be compiled with GOOS=linux
			// but the device is actually Android. Detect this by checking
			// for Termux-specific paths or the ANDROID_ROOT env variable.
			if goos == "linux" {
				if _, err := os.Stat("/data/data/com.termux"); err == nil {
					goos = "android"
				} else if os.Getenv("ANDROID_ROOT") != "" || os.Getenv("TERMUX_VERSION") != "" {
					goos = "android"
				}
			}

			exePath, err := os.Executable()
			if err != nil {
				return fmt.Errorf("could not determine executable path: %w", err)
			}
			if absPath, err := filepath.EvalSymlinks(exePath); err == nil {
				exePath = absPath
			}

			// 2. Query GitHub Releases
			fmt.Println("Checking GitHub for the latest release...")

			// Try standard HTTP client first, falling back to Google DNS resolver if system resolution fails
			apiClient := &http.Client{Timeout: 15 * time.Second}
			downloadClient := &http.Client{Timeout: 2 * time.Minute}
			resp, err := apiClient.Get("https://api.github.com/repos/crenoxhq/crenox/releases")
			if err != nil {
				fallbackTransport := &http.Transport{
					DialContext: (&net.Dialer{
						Resolver: &net.Resolver{
							PreferGo: true,
							Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
								d := net.Dialer{}
								return d.DialContext(ctx, "udp", "8.8.8.8:53")
							},
						},
					}).DialContext,
				}
				apiClient = &http.Client{Timeout: 15 * time.Second, Transport: fallbackTransport}
				downloadClient = &http.Client{Timeout: 2 * time.Minute, Transport: fallbackTransport}
				resp, err = apiClient.Get("https://api.github.com/repos/crenoxhq/crenox/releases")
				if err != nil {
					return fmt.Errorf("failed to reach github: %w", err)
				}
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("failed to get latest release: http status %d", resp.StatusCode)
			}

			var releases []releaseInfo

			if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
				return fmt.Errorf("failed to decode release JSON: %w", err)
			}

			var release *releaseInfo
			for i, r := range releases {
				isBeta := r.Prerelease || strings.Contains(r.TagName, "-beta") || strings.Contains(r.TagName, "-rc")
				if allowBeta || !isBeta {
					release = &releases[i]
					break
				}
			}

			if release == nil {
				return fmt.Errorf("no matching release found")
			}

			// Skip update if the active release binary is already at this version or newer.
			if version.Version != "dev" && !strings.HasPrefix(version.Version, "dev-") && !strings.Contains(version.Version, "dirty") {
				if strings.TrimPrefix(release.TagName, "v") == strings.TrimPrefix(version.Version, "v") || !updater.IsNewer(release.TagName, version.Version) {
					fmt.Printf("Crenox is already up to date (%s).\n", version.Version)
					return nil
				}
			}

			downloadURL, _, sha256URL := matchReleaseAsset(release.Assets, goos, goarch)

			// Fallback to go install if no raw binary is available.
			if downloadURL == "" {
				fmt.Printf("No matching pre-compiled binary found for %s/%s. Falling back to 'go install'...\n", goos, goarch)
				c := exec.Command("go", "install", "github.com/crenoxhq/crenox/v2/cmd/crenox@latest")
				c.Stdout = os.Stdout
				c.Stderr = os.Stderr
				if err := c.Run(); err != nil {
					return fmt.Errorf("update failed: %w", err)
				}
				fmt.Println("Crenox successfully updated to the latest version!")
				return nil
			}

			fmt.Printf("Found binary for %s/%s. Downloading %s...\n", goos, goarch, release.TagName)

			if err := verifyAndInstallBinary(downloadClient, exePath, downloadURL, sha256URL, skipVerify); err != nil {
				return err
			}

			fmt.Printf("Crenox successfully updated to %s!\n", release.TagName)
			return nil
		},
	}
	cmd.Flags().BoolVar(&allowBeta, "beta", false, "Allow updating to pre-release (beta) versions")
	cmd.Flags().BoolVar(&skipVerify, "skip-verify", false, "Bypass SHA-256 cryptographic checksum verification")
	return cmd
}

func matchReleaseAsset(assets []releaseAsset, goos, goarch string) (downloadURL, downloadName, sha256URL string) {
	disallowedSuffixes := []string{
		".tar.gz", ".tgz", ".tar.xz", ".zip",
		".sha256", ".deb", ".rpm", ".apk",
		".sig", ".pem", ".asc", ".minisig",
	}

	for _, asset := range assets {
		lowerName := strings.ToLower(asset.Name)
		if lowerName == "checksums.txt" {
			continue
		}
		disallowed := false
		for _, sfx := range disallowedSuffixes {
			if strings.HasSuffix(lowerName, sfx) {
				disallowed = true
				break
			}
		}
		if disallowed {
			continue
		}
		if goos != "windows" && strings.HasSuffix(lowerName, ".exe") {
			continue
		}

		// Normalize x86_64 before tokenizing on '-'/'_'/'/'/'.' so 'x86' never matches 'x86_64'.
		normalized := strings.ReplaceAll(lowerName, "x86_64", "amd64")
		tokens := strings.FieldsFunc(normalized, func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		})

		hasOS := false
		hasArch := false
		for _, tok := range tokens {
			if tok == goos || (goos == "darwin" && tok == "macos") {
				hasOS = true
			}
			switch goarch {
			case "amd64":
				if tok == "amd64" || tok == "x64" {
					hasArch = true
				}
			case "386":
				if tok == "386" || tok == "i386" || tok == "i686" || tok == "x86" {
					hasArch = true
				}
			case "arm64":
				if tok == "arm64" || tok == "aarch64" {
					hasArch = true
				}
			case "arm":
				if tok == "arm" || tok == "armv7" || tok == "armv6" || tok == "armhf" {
					hasArch = true
				}
			default:
				if tok == goarch {
					hasArch = true
				}
			}
		}

		if hasOS && hasArch {
			downloadURL = asset.BrowserDownloadURL
			downloadName = asset.Name
			break
		}
	}

	if downloadURL != "" {
		for _, asset := range assets {
			if asset.Name == downloadName+".sha256" {
				sha256URL = asset.BrowserDownloadURL
				break
			}
		}
	}
	return downloadURL, downloadName, sha256URL
}

// verifyAndInstallBinary downloads a binary, performs strict cryptographic verification, and atomically replaces targetPath.
func verifyAndInstallBinary(client *http.Client, targetPath, downloadURL, sha256URL string, skipVerify bool) error {
	out, err := os.CreateTemp(filepath.Dir(targetPath), ".crenox-tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create temporary file: %w", err)
	}
	tmpPath := out.Name()

	cleanup := func() {
		_ = os.Remove(tmpPath)
	}

	dlResp, err := client.Get(downloadURL)
	if err != nil {
		out.Close()
		cleanup()
		return fmt.Errorf("failed to download binary: %w", err)
	}
	defer dlResp.Body.Close()

	if dlResp.StatusCode != http.StatusOK {
		out.Close()
		cleanup()
		return fmt.Errorf("download failed with status: %d", dlResp.StatusCode)
	}

	if _, err := io.Copy(out, dlResp.Body); err != nil {
		out.Close()
		cleanup()
		return fmt.Errorf("failed to write binary to disk: %w", err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		cleanup()
		return fmt.Errorf("failed to flush binary to disk: %w", err)
	}
	if err := out.Close(); err != nil {
		cleanup()
		return fmt.Errorf("failed to close temporary binary file: %w", err)
	}

	if skipVerify {
		fmt.Println("WARNING: Bypassing SHA-256 cryptographic verification via --skip-verify.")
	} else {
		if sha256URL == "" {
			cleanup()
			return fmt.Errorf("SHA-256 checksum asset not found (use --skip-verify to override)")
		}

		fmt.Println("Verifying SHA-256 checksum...")
		shaResp, err := client.Get(sha256URL)
		if err != nil || shaResp.StatusCode != http.StatusOK {
			cleanup()
			errMsg := "could not fetch SHA-256 checksum file"
			if err != nil {
				errMsg = fmt.Sprintf("failed to fetch SHA-256 checksum file: %v", err)
			} else {
				errMsg = fmt.Sprintf("checksum download failed with HTTP status: %d", shaResp.StatusCode)
				shaResp.Body.Close()
			}
			return fmt.Errorf("%s (use --skip-verify to override)", errMsg)
		}
		defer shaResp.Body.Close()

		shaBytes, err := io.ReadAll(io.LimitReader(shaResp.Body, 4096))
		if err != nil {
			cleanup()
			return fmt.Errorf("failed to read SHA-256 checksum file: %w", err)
		}

		fields := strings.Fields(string(shaBytes))
		if len(fields) == 0 {
			cleanup()
			return fmt.Errorf("SHA-256 checksum file format is empty or invalid (use --skip-verify to override)")
		}

		expectedHash := strings.ToLower(fields[0])
		if !hex64Regex.MatchString(expectedHash) {
			cleanup()
			return fmt.Errorf("invalid SHA-256 checksum format: expected 64 hex characters, got %q (use --skip-verify to override)", expectedHash)
		}

		f, err := os.Open(tmpPath)
		if err != nil {
			cleanup()
			return fmt.Errorf("failed to open downloaded binary for checksum verification: %w", err)
		}
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			f.Close()
			cleanup()
			return fmt.Errorf("failed to compute checksum: %w", err)
		}
		f.Close()

		actualHash := strings.ToLower(hex.EncodeToString(h.Sum(nil)))
		if actualHash != expectedHash {
			cleanup()
			return fmt.Errorf("cryptographic checksum mismatch: expected %s, got %s", expectedHash, actualHash)
		}
		fmt.Println("Cryptographic SHA-256 integrity verified.")
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		cleanup()
		return fmt.Errorf("failed to set executable permissions: %w", err)
	}

	// Overwrite running executable atomically
	if err := os.Rename(tmpPath, targetPath); err != nil {
		cleanup()
		return fmt.Errorf("failed to safely replace binary (text file busy?): %w", err)
	}

	return nil
}
