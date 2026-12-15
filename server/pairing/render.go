package pairing

import (
	"embed"
	"fmt"
	"io"
	"strings"
	"text/template"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"shq": quoteForShell,
	"psq": quoteForPowerShell,
}).ParseFS(templateFS, "templates/*.tmpl"))

type scriptData struct {
	BaseURL       string
	HTTPS         bool
	Archives      []Archive
	ClientSection string
}

// quoteForShell returns the value as a single quoted POSIX shell word. Nothing is expanded inside single quotes,
// the only character that needs care is the single quote itself.
func quoteForShell(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

// quoteForPowerShell returns the value as a single quoted PowerShell string, where only the quote is special.
// The typographic quotes are treated as quotes by PowerShell too.
func quoteForPowerShell(v string) string {
	r := strings.NewReplacer("'", "''", "‘", "‘‘", "’", "’’", "‚", "‚‚", "‛", "‛‛")
	return "'" + r.Replace(v) + "'"
}

// quoteForTOML returns the value as a TOML basic string.
func quoteForTOML(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(v) + `"`
}

// clientSection renders the part of the client configuration that is the same on all platforms.
// The deposit must have passed ValidateCredentials, so no value spans more than one line.
func clientSection(d Deposit) string {
	return strings.Join([]string{
		"[client]",
		"  server = " + quoteForTOML(d.ConnectURL),
		"  fingerprint = " + quoteForTOML(d.Fingerprint),
		"  auth = " + quoteForTOML(d.ClientID+":"+d.Password),
		"  use_system_id = true",
		"  use_hostname = true",
	}, "\n")
}

// RenderInstaller writes the installer script for the given operating system.
func (s *Service) RenderInstaller(w io.Writer, targetOS string, d Deposit) error {
	if err := ValidateCredentials(d.ClientID, d.Password); err != nil {
		return err
	}
	for _, v := range []string{d.ConnectURL, d.Fingerprint} {
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("invalid server settings for pairing")
		}
	}

	archives, err := s.downloads.Latest(targetOS)
	if err != nil {
		return err
	}

	data := scriptData{
		BaseURL:       s.baseURL,
		HTTPS:         strings.HasPrefix(s.baseURL, "https://"),
		Archives:      archives,
		ClientSection: clientSection(d),
	}

	name := "install.sh.tmpl"
	if targetOS == OSWindows {
		name = "install.ps1.tmpl"
		// only one architecture is supported on Windows
		data.Archives = nil
		for _, a := range archives {
			if a.Arch == "x86_64" {
				data.Archives = []Archive{a}
			}
		}
	}

	return templates.ExecuteTemplate(w, name, data)
}
