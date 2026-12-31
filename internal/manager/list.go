package manager

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

type match struct {
	Domains  []string `json:"domain,omitempty"`
	Suffixes []string `json:"domain_suffix,omitempty"`
	IPs      []string `json:"ip_cidr,omitempty"`
}

func validDomain(name string) bool {
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func network(raw string) (string, error) {
	if ip, err := netip.ParseAddr(raw); err == nil && ip.Zone() == "" {
		return netip.PrefixFrom(ip, ip.BitLen()).String(), nil
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil || p.Masked() != p {
		return "", errors.New("invalid IP or unaligned CIDR")
	}
	return p.String(), nil
}

func parseList(body []byte) (match, error) {
	var result match
	seen := map[string]bool{}
	for i, row := range strings.Split(string(body), "\n") {
		text, _, _ := strings.Cut(row, "#")
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		var bucket *[]string
		if cidr, err := network(text); err == nil {
			text = cidr
			bucket = &result.IPs
		} else {
			var exact bool
			text, exact = strings.CutPrefix(text, "=")
			text = strings.ToLower(strings.TrimSuffix(text, "."))
			if !validDomain(text) || strings.Trim(text, ".0123456789") == "" {
				return match{}, fmt.Errorf("invalid domain or network on line %d", i+1)
			}
			if exact {
				bucket = &result.Domains
			} else {
				bucket = &result.Suffixes
			}
		}
		key := text
		if bucket == &result.Domains {
			key = "=" + text
		}
		if !seen[key] {
			*bucket = append(*bucket, text)
			seen[key] = true
		}
	}
	if len(seen) == 0 {
		return match{}, errors.New("empty list")
	}
	return result, nil
}
