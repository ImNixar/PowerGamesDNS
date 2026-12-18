package matcher

import (
	"sort"
	"strings"
	"sync"
)

// Action determines how a DNS query is handled.
type Action int

const (
	ActionDirect Action = iota
	ActionProxy
	ActionBlock
)

const (
	RuleCustomProxy       = "Custom Proxy"
	RuleCustomBlock       = "Custom Block"
	RuleCustomDirect      = "Custom Direct"
	RuleCustomRecord      = "Custom Record"
	RuleClientCustomRec   = "Client Custom Record"
	RuleDownloads         = "Game & App Downloads"
	RuleRealtimeDirect    = "Realtime Media"
	RuleUnproxyableDirect = "Unproxyable Port"
)

// PolicyMeta describes a preset policy category for UI/API rendering.
type PolicyMeta struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Action      string `json:"action"`
	DefaultOn   bool   `json:"default_on"`
	DomainCount int    `json:"domain_count"`
}

type policyFilter struct {
	disabled  map[string]bool
	allowList map[string]bool
	hasAllow  bool
}

func (f policyFilter) accept(rule string) bool {
	if isForcedDirect(rule) {
		return true
	}
	if f.disabled[rule] {
		return false
	}
	if rule == RuleCustomProxy || rule == RuleCustomBlock || rule == RuleCustomDirect {
		return true
	}
	if !f.hasAllow {
		return true
	}
	return f.allowList[rule]
}

var acceptAllFilter = policyFilter{}

type ruleSet struct {
	exact        map[string]string
	wildcard     map[string]string
	exactAlso    map[string][]string
	wildcardAlso map[string][]string
}

func newRuleSet() *ruleSet {
	return &ruleSet{
		exact:        make(map[string]string),
		wildcard:     make(map[string]string),
		exactAlso:    make(map[string][]string),
		wildcardAlso: make(map[string][]string),
	}
}

func (rs *ruleSet) index(rawDomain, ruleName string, overwrite bool) {
	d := normalizeDomain(rawDomain)
	if d == "" {
		return
	}
	wildOnly := false
	if strings.HasPrefix(d, "*.") {
		d = strings.TrimPrefix(d, "*.")
		if d == "" || strings.Contains(d, "*") {
			return
		}
		wildOnly = true
	} else if strings.Contains(d, "*") {
		return
	}

	if !wildOnly {
		rs.insert(rs.exact, rs.exactAlso, d, ruleName, overwrite)
	}
	rs.insert(rs.wildcard, rs.wildcardAlso, d, ruleName, overwrite)
}

func (rs *ruleSet) insert(primary map[string]string, also map[string][]string, d, ruleName string, overwrite bool) {
	if overwrite {
		primary[d] = ruleName
		delete(also, d)
		return
	}
	if cur, exists := primary[d]; !exists {
		primary[d] = ruleName
	} else if cur != ruleName {
		for _, prev := range also[d] {
			if prev == ruleName {
				return
			}
		}
		also[d] = append(also[d], ruleName)
	}
}

func (rs *ruleSet) unindex(rawDomain string) {
	d := normalizeDomain(rawDomain)
	d = strings.TrimPrefix(d, "*.")
	if d == "" {
		return
	}
	delete(rs.exact, d)
	delete(rs.exactAlso, d)
	delete(rs.wildcard, d)
	delete(rs.wildcardAlso, d)
}

func (rs *ruleSet) lookup(d string, f policyFilter) (string, bool) {
	if rule, ok := rs.exact[d]; ok {
		if f.accept(rule) {
			return rule, true
		}
		for _, alt := range rs.exactAlso[d] {
			if f.accept(alt) {
				return alt, true
			}
		}
	}

	// Longest-suffix wildcard walk without heap allocation.
	rem := d
	for rem != "" {
		if rule, ok := rs.wildcard[rem]; ok {
			if f.accept(rule) {
				return rule, true
			}
			for _, alt := range rs.wildcardAlso[rem] {
				if f.accept(alt) {
					return alt, true
				}
			}
		}
		idx := strings.IndexByte(rem, '.')
		if idx < 0 {
			break
		}
		rem = rem[idx+1:]
	}
	return "", false
}

// Matcher evaluates DNS domains against presets, forced-direct protections, download vetoes, and custom overrides.
type Matcher struct {
	mu                sync.RWMutex
	disabledRules     map[string]bool
	customRecords     map[string]string
	customProxiedList []string
	customBlockedList []string
	customDirectList  []string
	direct            *ruleSet
	blocked           *ruleSet
	realtime          *ruleSet
	downloads         *ruleSet
	proxied           *ruleSet
}

// NewMatcher builds a Matcher loaded with all presets, forced-direct groups, and default-off rules.
func NewMatcher() *Matcher {
	m := &Matcher{
		disabledRules: make(map[string]bool),
		customRecords: make(map[string]string),
	}
	for name := range defaultOffPresets {
		m.disabledRules[name] = true
	}
	m.rebuild(nil, nil, nil)
	return m
}

func (m *Matcher) rebuild(customProxied, customBlocked, customDirect []string) {
	m.direct = newRuleSet()
	m.blocked = newRuleSet()
	m.realtime = newRuleSet()
	m.downloads = newRuleSet()
	m.proxied = newRuleSet()

	presets := GetAllPresets()
	names := make([]string, 0, len(presets))
	for name := range presets {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		domains := presets[name]
		var target *ruleSet
		switch {
		case isBlockPreset(name):
			target = m.blocked
		case name == RuleDownloads:
			target = m.downloads
		default:
			target = m.proxied
		}
		for _, dom := range domains {
			target.index(dom, name, false)
		}
	}

	for groupName, domains := range forcedDirectGroups {
		for _, dom := range domains {
			m.realtime.index(dom, groupName, true)
		}
	}

	for _, dom := range customDirect {
		m.direct.index(dom, RuleCustomDirect, true)
	}
	for _, dom := range customBlocked {
		m.blocked.index(dom, RuleCustomBlock, true)
	}
	for _, dom := range customProxied {
		m.proxied.index(dom, RuleCustomProxy, true)
		m.realtime.unindex(dom)
		m.downloads.unindex(dom)
	}
}

// SetCustomRules atomically replaces custom domain lists and custom A/AAAA record overrides.
func (m *Matcher) SetCustomRules(customProxied, customBlocked, customDirect []string, customRecords map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.customProxiedList = append([]string(nil), customProxied...)
	m.customBlockedList = append([]string(nil), customBlocked...)
	m.customDirectList = append([]string(nil), customDirect...)
	m.rebuild(customProxied, customBlocked, customDirect)
	m.customRecords = make(map[string]string, len(customRecords))
	for k, v := range customRecords {
		nk := normalizeDomain(k)
		if nk != "" && strings.TrimSpace(v) != "" {
			m.customRecords[nk] = strings.TrimSpace(v)
		}
	}
}

// SetRuleEnabled enables or disables a preset by its display name.
func (m *Matcher) SetRuleEnabled(ruleName string, enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if enabled {
		delete(m.disabledRules, ruleName)
	} else {
		m.disabledRules[ruleName] = true
	}
}

// IsRuleEnabled reports whether a preset name is globally enabled.
func (m *Matcher) IsRuleEnabled(ruleName string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.disabledRules[ruleName]
}

// GetCustomRecord checks global custom A/AAAA overrides (exact then wildcard).
func (m *Matcher) GetCustomRecord(domain string) (string, bool) {
	d := normalizeDomain(domain)
	if d == "" {
		return "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if ip, ok := m.customRecords[d]; ok {
		return ip, true
	}
	rem := d
	for rem != "" {
		if ip, ok := m.customRecords["*."+rem]; ok {
			return ip, true
		}
		idx := strings.IndexByte(rem, '.')
		if idx < 0 {
			break
		}
		rem = rem[idx+1:]
	}
	return "", false
}

// LookupClientCustomRecord checks a subscriber's personal custom A/AAAA overrides.
func LookupClientCustomRecord(records map[string]string, domain string) (string, bool) {
	if len(records) == 0 {
		return "", false
	}
	d := normalizeDomain(domain)
	if d == "" {
		return "", false
	}
	if ip, ok := records[d]; ok && ip != "" {
		return ip, true
	}
	rem := d
	for rem != "" {
		if ip, ok := records["*."+rem]; ok && ip != "" {
			return ip, true
		}
		idx := strings.IndexByte(rem, '.')
		if idx < 0 {
			break
		}
		rem = rem[idx+1:]
	}
	return "", false
}

// Match evaluates domain using global rules.
func (m *Matcher) Match(domain string) (Action, string) {
	return m.MatchForClient(domain, nil)
}

// MatchForClient evaluates domain using global rules plus optional per-client allowed policy list.
func (m *Matcher) MatchForClient(domain string, clientPolicies []string) (Action, string) {
	d := normalizeDomain(domain)
	if d == "" {
		return ActionDirect, "Direct"
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	f := policyFilter{disabled: m.disabledRules}
	if len(clientPolicies) > 0 {
		f.hasAllow = true
		f.allowList = make(map[string]bool, len(clientPolicies))
		for _, p := range clientPolicies {
			f.allowList[p] = true
			if name, ok := PresetRuleKeys[p]; ok {
				f.allowList[name] = true
			}
		}
	}

	if rule, ok := m.direct.lookup(d, f); ok {
		return ActionDirect, rule
	}
	if rule, ok := m.blocked.lookup(d, f); ok {
		return ActionBlock, rule
	}
	if rule, ok := m.realtime.lookup(d, f); ok {
		return ActionDirect, rule
	}
	proxiedRule, hasProxied := m.proxied.lookup(d, f)
	if hasProxied && proxiedRule == RuleCustomProxy {
		return ActionProxy, proxiedRule
	}
	if _, isDL := m.downloads.lookup(d, acceptAllFilter); isDL && !f.accept(RuleDownloads) {
		return ActionDirect, RuleDownloads
	}
	if hasProxied {
		return ActionProxy, proxiedRule
	}
	return ActionDirect, "Direct"
}

// MatchingPreset describes a preset containing a rule matching the queried domain.
type MatchingPreset struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Action  string `json:"action"`
	Pattern string `json:"pattern"`
	Enabled bool   `json:"enabled"`
}

// EvalResult captures the full policy simulation decision for an admin domain test.
type EvalResult struct {
	Domain          string           `json:"domain"`
	Action          string           `json:"action"`
	MatchedRule     string           `json:"matched_rule"`
	MatchedPattern  string           `json:"matched_pattern"`
	CustomRecordIP  string           `json:"custom_record_ip,omitempty"`
	MatchingPresets []MatchingPreset `json:"matching_presets"`
}

// NormalizeQueryDomain extracts and normalizes a domain from user input (handles URLs, ports, trailing dots).
func NormalizeQueryDomain(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.LastIndexByte(s, '@'); idx >= 0 {
		s = s[idx+1:]
	}
	if idx := strings.LastIndexByte(s, ':'); idx > 0 {
		s = s[:idx]
	}
	return normalizeDomain(s)
}

// EvaluateDetailed returns exact matching rule/pattern details plus all presets containing the domain.
func (m *Matcher) EvaluateDetailed(rawDomain string, clientPolicies []string, clientCustomRecords map[string]string) EvalResult {
	d := NormalizeQueryDomain(rawDomain)
	res := EvalResult{
		Domain:      d,
		Action:      "DIRECT",
		MatchedRule: "Direct",
	}
	if d == "" {
		return res
	}

	presets := GetAllPresets()
	m.mu.RLock()
	for _, meta := range policyCatalogOrder {
		if pat, ok := matchPatternInList(d, presets[meta.Name]); ok {
			res.MatchingPresets = append(res.MatchingPresets, MatchingPreset{
				Key:     meta.Key,
				Name:    meta.Name,
				Action:  PresetAction(meta.Name),
				Pattern: pat,
				Enabled: !m.disabledRules[meta.Name],
			})
		}
	}
	customProxied := append([]string(nil), m.customProxiedList...)
	customBlocked := append([]string(nil), m.customBlockedList...)
	customDirect := append([]string(nil), m.customDirectList...)
	globalRecs := make(map[string]string, len(m.customRecords))
	for k, v := range m.customRecords {
		globalRecs[k] = v
	}
	m.mu.RUnlock()

	if ip, pat, ok := lookupCustomRecordWithPattern(clientCustomRecords, d); ok {
		res.Action = "CUSTOM_RECORD"
		res.MatchedRule = RuleClientCustomRec
		res.MatchedPattern = pat
		res.CustomRecordIP = ip
		return res
	}
	if ip, pat, ok := lookupCustomRecordWithPattern(globalRecs, d); ok {
		res.Action = "CUSTOM_RECORD"
		res.MatchedRule = RuleCustomRecord
		res.MatchedPattern = pat
		res.CustomRecordIP = ip
		return res
	}

	act, rule := m.MatchForClient(d, clientPolicies)
	res.MatchedRule = rule
	switch act {
	case ActionProxy:
		res.Action = "PROXY"
	case ActionBlock:
		res.Action = "BLOCK"
	default:
		res.Action = "DIRECT"
	}

	switch rule {
	case RuleCustomProxy:
		res.MatchedPattern, _ = matchPatternInList(d, customProxied)
	case RuleCustomBlock:
		res.MatchedPattern, _ = matchPatternInList(d, customBlocked)
	case RuleCustomDirect:
		res.MatchedPattern, _ = matchPatternInList(d, customDirect)
	case RuleDownloads:
		res.MatchedPattern, _ = matchPatternInList(d, PresetDownloads)
	case RuleRealtimeDirect, RuleUnproxyableDirect:
		res.MatchedPattern, _ = matchPatternInList(d, forcedDirectGroups[rule])
	default:
		if list, ok := presets[rule]; ok {
			res.MatchedPattern, _ = matchPatternInList(d, list)
		}
	}
	return res
}

func lookupCustomRecordWithPattern(records map[string]string, d string) (string, string, bool) {
	if len(records) == 0 {
		return "", "", false
	}
	if ip, ok := records[d]; ok && ip != "" {
		return ip, d, true
	}
	rem := d
	for rem != "" {
		pat := "*." + rem
		if ip, ok := records[pat]; ok && ip != "" {
			return ip, pat, true
		}
		idx := strings.IndexByte(rem, '.')
		if idx < 0 {
			break
		}
		rem = rem[idx+1:]
	}
	return "", "", false
}

func matchPatternInList(d string, patterns []string) (string, bool) {
	for _, p := range patterns {
		if normalizeDomain(p) == d {
			return p, true
		}
	}
	bestPat := ""
	bestLen := -1
	for _, p := range patterns {
		np := normalizeDomain(p)
		if !strings.HasPrefix(np, "*.") {
			continue
		}
		suffix := strings.TrimPrefix(np, "*.")
		if suffix == "" {
			continue
		}
		if (d == suffix || strings.HasSuffix(d, "."+suffix)) && len(suffix) > bestLen {
			bestLen = len(suffix)
			bestPat = p
		}
	}
	if bestPat != "" {
		return bestPat, true
	}
	return "", false
}

func normalizeDomain(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(s)
}
