package sub

import (
	"encoding/json"
	"errors"
)

// ErrHappEncrypted возвращается при попытке загрузить зашифрованную ссылку Happ.
var ErrHappEncrypted = errors.New("Эта ссылка зашифрована специально для приложения Happ (happ://crypt...) и не может быть открыта в других клиентах. Получите обычную ссылку подписки или ключ VLESS в панели или боте вашего провайдера.")

// ServerNode описывает один разобранный VPN-сервер или готовую конфигурацию Xray.
type ServerNode struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Protocol      string          `json:"protocol"` // vless, trojan, vmess, ss, raw
	Host          string          `json:"host"`
	Port          int             `json:"port"`
	RawURI        string          `json:"rawUri,omitempty"`
	RawConfig     json.RawMessage `json:"rawConfig,omitempty"`
	UUID          string          `json:"uuid,omitempty"`
	Password      string          `json:"password,omitempty"`
	Method        string          `json:"method,omitempty"`
	AlterID       int             `json:"alterId,omitempty"`
	Encryption    string          `json:"encryption,omitempty"`
	Flow          string          `json:"flow,omitempty"`
	Network       string          `json:"network,omitempty"`       // tcp, ws, grpc, httpupgrade, xhttp
	Security      string          `json:"security,omitempty"`      // none, tls, reality
	SNI           string          `json:"sni,omitempty"`
	Fingerprint   string          `json:"fingerprint,omitempty"`
	ALPN                 []string        `json:"alpn,omitempty"`
	AllowInsecure        bool            `json:"allowInsecure,omitempty"`
	PinnedPeerCertSha256 string          `json:"pinnedPeerCertSha256,omitempty"`
	PublicKey            string          `json:"publicKey,omitempty"`
	ShortID              string          `json:"shortId,omitempty"`
	SpiderX              string          `json:"spiderX,omitempty"`
	Path                 string          `json:"path,omitempty"`
	HostHeader           string          `json:"hostHeader,omitempty"`
	ServiceName          string          `json:"serviceName,omitempty"`
	GRPCMode             string          `json:"grpcMode,omitempty"`
	Authority            string          `json:"authority,omitempty"`
	XHTTPMode            string          `json:"xhttpMode,omitempty"`
	EarlyData            int             `json:"earlyData,omitempty"`
	HeaderType           string          `json:"headerType,omitempty"`
}
