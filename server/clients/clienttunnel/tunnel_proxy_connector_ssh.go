package clienttunnel

import (
	_ "embed" //to embed html templates
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/wwt/guac"
)

const (
	queryParCredential = "credential"
	queryParPrivateKey = "private-key"
	queryParPassphrase = "passphrase"
	queryParFontSize   = "font-size"

	sshDefaultWidth    = 1024
	sshDefaultHeight   = 768
	sshDefaultFontSize = 12
	sshMaxFormBytes    = 64 * 1024
)

//go:embed guac/ssh-index.html
var sshIndexHTML string

//go:embed guac/ssh-start-tunnel.html
var sshStartTunnelHTML string

//go:embed guac/guacamole-common.min.js
var guacamoleCommonJS []byte

// TunnelProxyConnectorSSH brings a ssh tunnel as terminal into the browser via guacd (Guacamole server)
type TunnelProxyConnectorSSH struct {
	tunnelProxy         *InternalTunnelProxy
	guacWebsocketServer *guac.WebsocketServer
	tokenStore          *sshTokenStore
}

func NewTunnelConnectorSSH(tp *InternalTunnelProxy) *TunnelProxyConnectorSSH {
	tpc := &TunnelProxyConnectorSSH{tunnelProxy: tp}
	tpc.guacWebsocketServer = guac.NewWebsocketServer(tpc.connectToGuacamole)
	tpc.tokenStore = newSSHTokenStore()

	return tpc
}

// InitRouter called when tunnel proxy is started
func (tc *TunnelProxyConnectorSSH) InitRouter(router *mux.Router) *mux.Router {
	router.Use(tc.tunnelProxy.noCache)
	router.Use(securityHeaders)
	router.Use(tc.handleFormValues)

	// The websocket needs a token, which is only given out by the pages below.
	router.Handle("/websocket-tunnel", tc.guacWebsocketServer)
	router.HandleFunc("/js/guacamole-common.min.js", serveGuacamoleCommonJS)

	router.Handle("/", tc.requireLogin(http.HandlerFunc(tc.serveIndex)))
	router.Handle("/createToken", tc.requireLogin(http.HandlerFunc(tc.serveTunnelStarter))).Methods(http.MethodPost)

	return router
}

// securityHeaders keeps the pages of the terminal out of frames and their URLs out of referrers.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// requireLogin lets only signed-in users of the rport server with access to the client pass, if configured.
// Forms must be sent by a page of the tunnel proxy itself.
func (tc *TunnelProxyConnectorSSH) requireLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			tc.tunnelProxy.Logger.Infof("TunnelProxyConnectorSSH: rejected request from another origin %q", r.Header.Get("Origin"))
			tc.tunnelProxy.sendHTML(w, http.StatusForbidden, "This form can be sent from this page only.")
			return
		}
		if !tc.tunnelProxy.Config.SSHTerminalRequireLogin {
			next.ServeHTTP(w, r)
			return
		}

		provider := tc.tunnelProxy.Config.SSHCredentials
		if provider == nil {
			tc.tunnelProxy.sendHTML(w, http.StatusForbidden, "The ssh terminal requires a login, which is not available.")
			return
		}

		_, err := provider.AuthorizeSSHTerminal(r, tc.tunnelProxy.ClientID)
		switch {
		case err == nil:
			next.ServeHTTP(w, r)
		case errors.Is(err, ErrSSHCredentialsNotAuthenticated):
			tc.tunnelProxy.sendHTML(w, http.StatusUnauthorized, "Sign in to the rport user interface in this browser, then reload this page.")
		case errors.Is(err, ErrSSHTerminalForbidden):
			tc.tunnelProxy.sendHTML(w, http.StatusForbidden, "Your user is not allowed to open a terminal on this client.")
		default:
			tc.tunnelProxy.Logger.Errorf("TunnelProxyConnectorSSH: cannot authorize user: %v", err)
			tc.tunnelProxy.sendHTML(w, http.StatusInternalServerError, "The login could not be checked.")
		}
	})
}

func serveGuacamoleCommonJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(guacamoleCommonJS)
}

func (tc *TunnelProxyConnectorSSH) serveIndex(w http.ResponseWriter, r *http.Request) {
	tc.renderIndex(w, r, r.Form.Get(queryParGuacError))
}

func (tc *TunnelProxyConnectorSSH) renderIndex(w http.ResponseWriter, r *http.Request, errorMessage string) {
	if tc.tunnelProxy.Config.GuacdAddress == "" {
		tc.tunnelProxy.sendHTML(w, http.StatusBadRequest, "No guacd configured.")
		return
	}

	credentials, credentialsHint := tc.listCredentials(r)

	templateData := map[string]interface{}{
		queryParUsername:  r.Form.Get(queryParUsername),
		queryParTitle:     r.Form.Get(queryParTitle),
		queryParFontSize:  r.Form.Get(queryParFontSize),
		"errorMessage":    errorMessage,
		"isError":         errorMessage != "",
		"credentials":     credentials,
		"hasCredentials":  len(credentials) > 0,
		"credentialsHint": credentialsHint,
	}

	tc.tunnelProxy.serveTemplate(w, r, sshIndexHTML, templateData)
}

// listCredentials returns the stored credentials the user of the request can use and a hint if there are none.
func (tc *TunnelProxyConnectorSSH) listCredentials(r *http.Request) ([]SSHCredentialRef, string) {
	provider := tc.tunnelProxy.Config.SSHCredentials
	if provider == nil {
		return nil, ""
	}

	credentials, err := provider.ListSSHCredentials(r, tc.tunnelProxy.ClientID)
	switch {
	case err == nil && len(credentials) == 0:
		return nil, "No stored credentials for this client. Add a vault entry with the key ssh:<username> to store one."
	case err == nil:
		return credentials, ""
	case errors.Is(err, ErrSSHCredentialsNotAuthenticated):
		return nil, "Sign in to the rport user interface in this browser to use stored credentials."
	case errors.Is(err, ErrSSHCredentialsForbidden):
		return nil, "Your user is not allowed to use stored credentials."
	case errors.Is(err, ErrSSHCredentialsVaultLocked):
		return nil, "The vault is locked. Unlock it to use stored credentials."
	default:
		tc.tunnelProxy.Logger.Errorf("TunnelProxyConnectorSSH: cannot list stored credentials: %v", err)
		return nil, "Stored credentials are not available."
	}
}

func (tc *TunnelProxyConnectorSSH) serveTunnelStarter(w http.ResponseWriter, r *http.Request) {
	token := &sshToken{
		username:   r.PostForm.Get(queryParUsername),
		password:   r.PostForm.Get(queryParPassword),
		privateKey: r.PostForm.Get(queryParPrivateKey),
		passphrase: r.PostForm.Get(queryParPassphrase),
		width:      r.PostForm.Get(queryParWidth),
		height:     r.PostForm.Get(queryParHeight),
		fontSize:   r.PostForm.Get(queryParFontSize),
	}
	if token.privateKey != "" {
		token.privateKey = NewSSHCredential(SSHCredentialRef{}, token.privateKey).PrivateKey
	}

	if credentialID := r.PostForm.Get(queryParCredential); credentialID != "" {
		credential, errMsg := tc.loadCredential(r, credentialID)
		if errMsg != "" {
			tc.renderIndex(w, r, errMsg)
			return
		}
		token.username = credential.Username
		token.password = credential.Password
		token.privateKey = credential.PrivateKey
	}

	if token.username == "" {
		tc.renderIndex(w, r, "A username is required.")
		return
	}

	id := uuid.New().String()
	tc.tokenStore.Add(id, token)

	templateData := map[string]interface{}{
		"token":          id,
		queryParUsername: token.username,
		queryParTitle:    r.PostForm.Get(queryParTitle),
		queryParFontSize: token.fontSize,
	}

	tc.tunnelProxy.serveTemplate(w, r, sshStartTunnelHTML, templateData)
}

// loadCredential reads a stored credential. It returns a message for the user on failure.
func (tc *TunnelProxyConnectorSSH) loadCredential(r *http.Request, credentialID string) (*SSHCredential, string) {
	provider := tc.tunnelProxy.Config.SSHCredentials
	if provider == nil {
		return nil, "Stored credentials are not available."
	}
	if !sameOrigin(r) {
		tc.tunnelProxy.Logger.Infof("TunnelProxyConnectorSSH: rejected use of a stored credential from another origin %q", r.Header.Get("Origin"))
		return nil, "Stored credentials can be used from this page only."
	}
	id, err := strconv.Atoi(credentialID)
	if err != nil || id <= 0 {
		return nil, "Invalid stored credential."
	}

	credential, err := provider.GetSSHCredential(r, tc.tunnelProxy.ClientID, id)
	switch {
	case err == nil && credential != nil:
		return credential, ""
	case errors.Is(err, ErrSSHCredentialsNotAuthenticated):
		return nil, "Sign in to the rport user interface in this browser to use stored credentials."
	case errors.Is(err, ErrSSHCredentialsForbidden):
		return nil, "Your user is not allowed to use this stored credential."
	case errors.Is(err, ErrSSHCredentialsVaultLocked):
		return nil, "The vault is locked. Unlock it to use stored credentials."
	case errors.Is(err, ErrSSHCredentialNotFound):
		return nil, "The stored credential does not exist for this client."
	default:
		tc.tunnelProxy.Logger.Errorf("TunnelProxyConnectorSSH: cannot read stored credential %d: %v", id, err)
		return nil, "The stored credential could not be read."
	}
}

// sameOrigin reports whether a request was sent by a page of the tunnel proxy itself.
// Browsers send the Origin header with every cross-origin POST request.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return u.Host == r.Host
}

// connectToGuacamole creates the tunnel to the remote machine (via guacd)
func (tc *TunnelProxyConnectorSSH) connectToGuacamole(r *http.Request) (guac.Tunnel, error) {
	tc.tunnelProxy.Logger.Infof("TunnelProxyConnectorSSH: connect to tunnel: %s", tc.tunnelProxy.TunnelAddr())

	token := tc.tokenStore.Take(r.Form.Get(queryParToken))
	if token == nil {
		tc.tunnelProxy.Logger.Errorf("TunnelProxyConnectorSSH: unknown or expired token")
		return nil, errors.New("unknown or expired token")
	}

	config := newSSHGuacConfig(tc.tunnelProxy.TunnelHost, tc.tunnelProxy.TunnelPort, token)

	addr, err := net.ResolveTCPAddr("tcp", tc.tunnelProxy.Config.GuacdAddress)
	if err != nil {
		tc.tunnelProxy.Logger.Errorf("error while resolving guacd address:%v", err)
		return nil, err
	}

	conn, err := net.DialTCP("tcp", nil, addr)
	if err != nil {
		tc.tunnelProxy.Logger.Errorf("error while connecting to guacd:%v", err)
		return nil, err
	}

	stream := guac.NewStream(conn, guac.SocketTimeout)

	// the configuration holds secrets, so it is not logged
	err = stream.Handshake(config)
	if err != nil {
		tc.tunnelProxy.Logger.Errorf("Handshaking with guacd failed with %v", err)
		return nil, err
	}

	return guac.NewSimpleTunnel(stream), nil
}

func newSSHGuacConfig(host, port string, token *sshToken) *guac.Config {
	config := guac.NewGuacamoleConfiguration()

	config.Protocol = "ssh"
	config.Parameters["hostname"] = host
	config.Parameters["port"] = port
	config.Parameters[queryParUsername] = token.username
	if token.privateKey != "" {
		config.Parameters[queryParPrivateKey] = token.privateKey
		if token.passphrase != "" {
			config.Parameters[queryParPassphrase] = token.passphrase
		}
	} else {
		config.Parameters[queryParPassword] = token.password
	}
	config.Parameters[queryParFontSize] = strconv.Itoa(intInRange(token.fontSize, 6, 48, sshDefaultFontSize))
	config.Parameters["scrollback"] = "5000"
	config.Parameters["terminal-type"] = "xterm-256color"

	config.OptimalScreenWidth = intInRange(token.width, 200, 8192, sshDefaultWidth)
	config.OptimalScreenHeight = intInRange(token.height, 100, 8192, sshDefaultHeight)
	config.OptimalResolution = 96

	return config
}

func intInRange(value string, min, max, fallback int) int {
	n, err := strconv.Atoi(value)
	if err != nil || n < min || n > max {
		return fallback
	}
	return n
}

// handleFormValues middleware to handle parsing form values
func (tc *TunnelProxyConnectorSSH) handleFormValues(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, sshMaxFormBytes)
		err := r.ParseForm()
		if err != nil {
			tc.tunnelProxy.Logger.Errorf("Error parsing form values: %v", err)
			tc.tunnelProxy.sendHTML(w, http.StatusBadRequest, "Cannot parse form values")
			return
		}
		next.ServeHTTP(w, r)
	})
}
