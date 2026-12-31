package manager

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type node struct {
	Server      string
	Port        uint16
	UUID        string
	SNI         string
	Fingerprint string
	Flow        string
	PublicKey   string
	ShortID     string
}

var validUUID = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")

func parseNode(raw string) (node, error) {
	var n node
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "vless" || u.User == nil || (u.Path != "" && u.Path != "/") {
		return n, errors.New("expected a VLESS link")
	}
	n.UUID = strings.ToLower(u.User.Username())
	if _, set := u.User.Password(); set || !validUUID.MatchString(n.UUID) {
		return n, errors.New("invalid VLESS identity")
	}
	n.Server = strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(n.Server); err == nil && ip.Zone() == "" {
		n.Server = ip.String()
	} else if !validDomain(n.Server) || strings.Trim(n.Server, "0123456789.") == "" {
		return n, errors.New("invalid server")
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return n, errors.New("invalid server port")
	}
	n.Port = uint16(port)
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return n, errors.New("invalid parameters")
	}
	for key, vals := range q {
		if len(vals) != 1 {
			return n, errors.New("repeated parameter")
		}
		switch key {
		case "encryption", "type", "flow", "security", "sni", "fp", "pbk", "sid":
		default:
			return n, errors.New("unsupported VLESS option")
		}
	}
	if enc := q.Get("encryption"); enc != "" && enc != "none" {
		return n, errors.New("unsupported VLESS encryption")
	}
	if transport := q.Get("type"); transport != "" && transport != "tcp" && transport != "raw" {
		return n, errors.New("only TCP is supported")
	}
	n.Flow = q.Get("flow")
	if n.Flow != "" && n.Flow != "xtls-rprx-vision" {
		return n, errors.New("unsupported flow")
	}
	n.SNI = strings.ToLower(q.Get("sni"))
	if n.SNI != "" && !validDomain(n.SNI) {
		return n, errors.New("invalid SNI")
	}
	n.Fingerprint = q.Get("fp")
	switch q.Get("security") {
	case "tls":
		if q.Has("pbk") || q.Has("sid") {
			return n, errors.New("unexpected Reality fields")
		}
	case "reality":
		n.PublicKey = q.Get("pbk")
		n.ShortID = strings.ToLower(q.Get("sid"))
		key, err := base64.RawURLEncoding.DecodeString(n.PublicKey)
		if err != nil || len(key) != 32 || n.SNI == "" {
			return n, errors.New("expected Reality public key and SNI")
		}
		if _, err := hex.DecodeString(n.ShortID); err != nil || len(n.ShortID) > 16 {
			return n, errors.New("invalid Reality short ID")
		}
		if n.Fingerprint == "" {
			n.Fingerprint = "chrome"
		}
	default:
		return n, errors.New("expected TLS or Reality")
	}
	return n, nil
}

func parseFeed(data []byte) ([]node, error) {
	text := strings.TrimSpace(string(data))
	if !strings.Contains(text, "://") {
		raw := strings.TrimRight(text, "=")
		decoded, err := base64.RawStdEncoding.DecodeString(raw)
		if err != nil {
			decoded, err = base64.RawURLEncoding.DecodeString(raw)
		}
		if err != nil {
			return nil, errors.New("invalid subscription encoding")
		}
		text = string(decoded)
	}
	var nodes []node
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n, err := parseNode(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return nil, errors.New("empty subscription")
	}
	return nodes, nil
}

func (n node) outbound(tag string) map[string]any {
	tls := map[string]any{"enabled": true}
	if n.SNI != "" {
		tls["server_name"] = n.SNI
	}
	if n.Fingerprint != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": n.Fingerprint}
	}
	if n.PublicKey != "" {
		tls["reality"] = map[string]any{"enabled": true, "public_key": n.PublicKey, "short_id": n.ShortID}
	}
	out := map[string]any{"type": "vless", "tag": tag, "server": n.Server, "server_port": n.Port, "uuid": n.UUID, "tls": tls}
	if n.Flow != "" {
		out["flow"] = n.Flow
	}
	return out
}
