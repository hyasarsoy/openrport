// Package pairing implements the pairing service built into rportd.
//
// A pairing code is created for existing client credentials. Whoever presents the code receives an installer
// script that installs the rport client and connects it to this server. The client archives are served by this
// server too, so pairing a client does not involve any third party.
package pairing

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/patrickmn/go-cache"

	"github.com/openrport/openrport/share/random"
)

const (
	// CodeLength is the length of a pairing code. With the 58 characters of the alphabet a code carries about
	// 70 bits, far out of reach for guessing during its short life.
	CodeLength = 12
	// codeAlphabet omits characters that are easily confused
	codeAlphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ123456789"

	// RoutePrefix is the path of the service below the API prefix
	RoutePrefix = "/pairing"

	OSLinux   = "linux"
	OSWindows = "windows"

	maxCredentialLength = 256
)

var (
	ErrCodeNotFound       = errors.New("pairing code not found or expired")
	ErrInvalidCredentials = errors.New("client auth id or password contains unsupported characters")
)

// Deposit holds what an installer script needs to connect a client.
type Deposit struct {
	ConnectURL  string
	Fingerprint string
	ClientID    string
	Password    string
}

// Response is returned when a pairing code has been created. It has the format of the stand-alone pairing service.
type Response struct {
	PairingCode string     `json:"pairing_code"`
	Expires     time.Time  `json:"expires"`
	Installers  Installers `json:"installers"`
}

type Installers struct {
	Linux   string `json:"linux"`
	Windows string `json:"windows"`
}

type Service struct {
	cfg       Config
	baseURL   string
	redeemMu  sync.Mutex
	codes     *cache.Cache
	downloads *Downloads
}

// NewService creates the service. apiPrefix is the path prefix of the API the routes are mounted to.
func NewService(cfg Config, apiPrefix string) *Service {
	return &Service{
		cfg:       cfg,
		baseURL:   cfg.URL + apiPrefix + RoutePrefix,
		codes:     cache.New(cfg.CodeTTL, time.Minute),
		downloads: NewDownloads(cfg.DownloadsDir),
	}
}

// BaseURL returns the public URL of the service.
func (s *Service) BaseURL() string {
	return s.baseURL
}

func (s *Service) Downloads() *Downloads {
	return s.downloads
}

// ValidateCredentials rejects values that cannot be written safely into a script or a config file.
func ValidateCredentials(clientID, password string) error {
	for _, v := range []string{clientID, password} {
		if v == "" || len(v) > maxCredentialLength {
			return ErrInvalidCredentials
		}
		for _, r := range v {
			if unicode.IsControl(r) || r == unicode.ReplacementChar {
				return ErrInvalidCredentials
			}
		}
	}
	return nil
}

// Create stores the deposit and returns the code together with the commands to run on the client.
func (s *Service) Create(d Deposit) (*Response, error) {
	if err := ValidateCredentials(d.ClientID, d.Password); err != nil {
		return nil, err
	}

	code := random.String(CodeLength, codeAlphabet)
	if err := s.codes.Add(code, d, s.cfg.CodeTTL); err != nil {
		return nil, fmt.Errorf("failed to store pairing code: %w", err)
	}

	scriptURL := s.baseURL + "/" + code

	return &Response{
		PairingCode: code,
		Expires:     time.Now().UTC().Add(s.cfg.CodeTTL),
		Installers: Installers{
			Linux: fmt.Sprintf("curl -fsSL '%s' -o rport-installer.sh\nsudo sh rport-installer.sh", scriptURL),
			Windows: fmt.Sprintf("[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12\n"+
				"Invoke-WebRequest -UseBasicParsing -Uri '%s' -OutFile rport-installer.ps1\n"+
				"powershell -ExecutionPolicy Bypass -File .\\rport-installer.ps1", scriptURL),
		},
	}, nil
}

// Redeem returns the deposit of a code. With single use codes the code is gone afterwards.
func (s *Service) Redeem(code string) (Deposit, error) {
	// lookup and removal must not interleave, otherwise two requests could redeem the same single use code
	s.redeemMu.Lock()
	defer s.redeemMu.Unlock()

	val, found := s.codes.Get(code)
	if !found {
		return Deposit{}, ErrCodeNotFound
	}
	if s.cfg.SingleUseCodes {
		s.codes.Delete(code)
	}

	return val.(Deposit), nil
}

// DetectOS tells which installer a requester wants. PowerShell identifies itself by its user agent,
// the query parameter "os" overrides the detection.
func DetectOS(userAgent, osParam string) string {
	switch strings.ToLower(osParam) {
	case OSWindows:
		return OSWindows
	case OSLinux:
		return OSLinux
	}
	if strings.Contains(userAgent, "PowerShell") {
		return OSWindows
	}
	return OSLinux
}
