package updater

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/crenoxhq/crenox/v2/pkg/version"
)

const (
	cacheFile = ".config/crenox/last_check.json"
)

type cacheData struct {
	LastCheck     time.Time `json:"last_check"`
	LatestVersion string    `json:"latest_version"`
}

func CheckForUpdateAsync() <-chan string {
	res := make(chan string, 1)
	go func() {
		defer close(res)

		home, err := os.UserHomeDir()
		if err != nil {
			return
		}
		cachePath := filepath.Join(home, cacheFile)

		var cache cacheData
		if data, err := os.ReadFile(cachePath); err == nil {
			_ = json.Unmarshal(data, &cache)
		}

		now := time.Now()
		if now.Sub(cache.LastCheck) < 24*time.Hour {
			if isNewer(cache.LatestVersion, version.Version) {
				res <- fmt.Sprintf("Notice: Crenox update (%s) is available! Run 'crenox update' to upgrade.", cache.LatestVersion)
			}
			return
		}

		client := &http.Client{Timeout: 500 * time.Millisecond}
		resp, err := client.Get("https://api.github.com/repos/crenoxhq/crenox/releases")
		if err != nil {
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return
		}

		var releases []struct {
			TagName    string `json:"tag_name"`
			Prerelease bool   `json:"prerelease"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
			return
		}

		var latestStable string
		for _, r := range releases {
			if !r.Prerelease && !strings.Contains(r.TagName, "-beta") && !strings.Contains(r.TagName, "-rc") {
				latestStable = r.TagName
				break
			}
		}

		if latestStable == "" {
			return
		}

		cache.LastCheck = now
		cache.LatestVersion = latestStable

		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
			if data, err := json.Marshal(cache); err == nil {
				if tmp, err := os.CreateTemp(filepath.Dir(cachePath), ".last_check-*.tmp"); err == nil {
					tmpPath := tmp.Name()
					if _, werr := tmp.Write(data); werr == nil {
						if cerr := tmp.Close(); cerr == nil {
							_ = os.Rename(tmpPath, cachePath)
						} else {
							_ = os.Remove(tmpPath)
						}
					} else {
						_ = tmp.Close()
						_ = os.Remove(tmpPath)
					}
				}
			}
		}

		if IsNewer(cache.LatestVersion, version.Version) {
			res <- fmt.Sprintf("Notice: Crenox update (%s) is available! Run 'crenox update' to upgrade.", cache.LatestVersion)
		}
	}()
	return res
}

// IsNewer reports whether latest is a higher semantic version than current.
func IsNewer(latest, current string) bool {
	if latest == "" || current == "dev" || strings.HasPrefix(current, "dev-") || strings.Contains(current, "dirty") {
		return false
	}
	stripBuild := func(v string) string {
		if idx := strings.IndexByte(v, '+'); idx != -1 {
			return v[:idx]
		}
		return v
	}
	latest = stripBuild(strings.TrimPrefix(latest, "v"))
	current = stripBuild(strings.TrimPrefix(current, "v"))

	// Helper to extract numeric part before any hyphen
	getNum := func(part string) int {
		if idx := strings.IndexByte(part, '-'); idx != -1 {
			part = part[:idx]
		}
		n, _ := strconv.Atoi(part)
		return n
	}

	lParts := strings.Split(latest, ".")
	cParts := strings.Split(current, ".")

	for i := 0; i < 3; i++ {
		l := 0
		c := 0
		if i < len(lParts) {
			l = getNum(lParts[i])
		}
		if i < len(cParts) {
			c = getNum(cParts[i])
		}
		if l > c {
			return true
		}
		if l < c {
			return false
		}
	}

	// If the major.minor.patch are equal, check if current is a pre-release and latest is stable
	// e.g. latest = "2.0.5", current = "2.0.5-beta"
	if !strings.Contains(latest, "-") && strings.Contains(current, "-") {
		return true
	}

	return false
}

func isNewer(latest, current string) bool {
	return IsNewer(latest, current)
}
