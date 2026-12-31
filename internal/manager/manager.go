package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

type policy struct {
	Version       int                 `json:"version"`
	Direct        []string            `json:"direct_cidrs"`
	Lists         map[string]source   `json:"lists"`
	Subscriptions map[string]source   `json:"subscriptions"`
	Groups        map[string][]string `json:"groups"`
	Interfaces    map[string]string   `json:"interfaces"`
	Rules         []struct {
		List string `json:"list"`
		Via  string `json:"via"`
	} `json:"rules"`
}

var validID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$")
var validDevice = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$")

func (p policy) outboundTag(via string) string {
	if via == "direct" {
		return via
	}
	if _, ok := p.Interfaces[via]; ok {
		return "interface-" + via
	}
	if _, ok := p.Groups[via]; ok {
		return "group-" + via
	}
	return ""
}

func (p policy) validate() error {
	if p.Version != 1 || len(p.Rules) == 0 {
		return errors.New("expected version 1 and at least one route")
	}
	for _, set := range []map[string]source{p.Lists, p.Subscriptions} {
		for id := range set {
			if !validID.MatchString(id) {
				return errors.New("invalid source identifier")
			}
		}
	}
	for group, sources := range p.Groups {
		if !validID.MatchString(group) || group == "direct" || len(sources) == 0 {
			return errors.New("invalid group or empty group")
		}
		for _, id := range sources {
			if _, ok := p.Subscriptions[id]; !ok {
				return fmt.Errorf("group %s refers to an unknown subscription", group)
			}
		}
	}
	for alias, device := range p.Interfaces {
		if !validID.MatchString(alias) || alias == "direct" || !validDevice.MatchString(device) {
			return errors.New("invalid interface alias or network device name")
		}
		if _, exists := p.Groups[alias]; exists {
			return fmt.Errorf("interface %s conflicts with a group name", alias)
		}
	}
	for i, r := range p.Rules {
		if _, ok := p.Lists[r.List]; !ok {
			return fmt.Errorf("rule %d refers to an unknown list", i+1)
		}
		if p.outboundTag(r.Via) == "" {
			return fmt.Errorf("rule %d refers to an unknown group or interface", i+1)
		}
	}
	for _, raw := range p.Direct {
		if _, err := network(raw); err != nil {
			return fmt.Errorf("direct_cidrs: %w", err)
		}
	}
	return nil
}

func loadPolicy(path string) (policy, error) {
	var p policy
	file, err := os.Open(path)
	if err != nil {
		return p, errors.New("cannot open policy file")
	}
	defer file.Close()
	raw, err := readLimited(file)
	if err != nil {
		return p, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&p) != nil || decoder.Decode(new(any)) != io.EOF {
		return p, fmt.Errorf("invalid policy or unknown field near byte %d", decoder.InputOffset())
	}
	return p, p.validate()
}

type Plan struct {
	Nodes, Groups, Interfaces, Rules int
	data                             []byte
	inputs                           []string
}

func Build(ctx context.Context, path string) (*Plan, error) {
	return build(ctx, path, &http.Client{Timeout: 20 * time.Second})
}

func build(ctx context.Context, path string, client *http.Client) (*Plan, error) {
	p, err := loadPolicy(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, errors.New("cannot open policy directory")
	}
	defer root.Close()
	lists := map[string]match{}
	feeds := map[string][]node{}
	for _, name := range slices.Sorted(maps.Keys(p.Lists)) {
		body, err := p.Lists[name].read(ctx, root, client)
		if err == nil {
			lists[name], err = parseList(body)
		}
		if err != nil {
			return nil, fmt.Errorf("list %s: %w", name, err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(p.Subscriptions)) {
		body, err := p.Subscriptions[name].read(ctx, root, client)
		if err == nil {
			feeds[name], err = parseFeed(body)
		}
		if err != nil {
			return nil, fmt.Errorf("subscription %s: %w", name, err)
		}
	}
	plan, err := p.render(lists, feeds)
	if err != nil {
		return nil, err
	}
	plan.inputs = []string{path}
	for _, set := range []map[string]source{p.Lists, p.Subscriptions} {
		for _, src := range set {
			if src.File != "" {
				plan.inputs = append(plan.inputs, filepath.Join(filepath.Dir(path), src.File))
			}
		}
	}
	return plan, nil
}

type routeRule struct {
	Action string `json:"action"`
	match
	Outbound string `json:"outbound"`
}

func (p policy) render(lists map[string]match, feeds map[string][]node) (*Plan, error) {
	routes := []routeRule{}
	if len(p.Direct) > 0 {
		var bypass match
		for _, raw := range p.Direct {
			cidr, _ := network(raw)
			bypass.IPs = append(bypass.IPs, cidr)
		}
		routes = append(routes, routeRule{"route", bypass, "direct"})
	}
	for _, r := range p.Rules {
		routes = append(routes, routeRule{"route", lists[r.List], p.outboundTag(r.Via)})
	}
	outbounds := []map[string]any{{"tag": "direct", "type": "direct"}}
	for _, alias := range slices.Sorted(maps.Keys(p.Interfaces)) {
		outbounds = append(outbounds, map[string]any{
			"type":           "direct",
			"tag":            p.outboundTag(alias),
			"bind_interface": p.Interfaces[alias],
		})
	}
	tags := map[node]string{}
	members := map[string][]string{}
	for _, source := range slices.Sorted(maps.Keys(feeds)) {
		for _, n := range feeds[source] {
			if _, ok := tags[n]; !ok {
				tag := fmt.Sprintf("node-%d", len(tags)+1)
				tags[n] = tag
				outbounds = append(outbounds, n.outbound(tag))
			}
			members[source] = append(members[source], tags[n])
		}
	}
	for _, group := range slices.Sorted(maps.Keys(p.Groups)) {
		seen := map[string]bool{}
		var pool []string
		for _, source := range p.Groups[group] {
			for _, tag := range members[source] {
				if !seen[tag] {
					pool = append(pool, tag)
					seen[tag] = true
				}
			}
		}
		outbounds = append(outbounds, map[string]any{"type": "urltest", "tag": "group-" + group, "outbounds": pool, "interval": "1m", "tolerance": 50})
	}
	data, err := json.MarshalIndent(map[string]any{
		"dns":       map[string]any{"servers": []map[string]string{{"type": "local", "tag": "system"}}},
		"inbounds":  []map[string]any{{"type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": 2080}},
		"outbounds": outbounds,
		"route":     map[string]any{"rules": routes, "final": "direct", "default_domain_resolver": "system"},
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return &Plan{Nodes: len(tags), Groups: len(p.Groups), Interfaces: len(p.Interfaces), Rules: len(routes), data: append(data, '\n')}, nil
}
