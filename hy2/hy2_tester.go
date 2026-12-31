package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultTestURL   = "http://cp.cloudflare.com/generate_204"
	defaultMaxTest   = 0 // 0 = test ALL parsed Hy2 servers
	defaultBatchSize = 100
	batchConcurrency = 4
	fetchTimeout     = 12 * time.Second
	proxyTimeout     = 6 * time.Second
	maxFeedBytes     = 20 << 20 // 20 MiB per feed
	baseListenPort   = 16000
	portStride       = defaultBatchSize + 50
	portSlotCount    = 40 // local ports within 16000..21949
)

type node struct {
	host       string
	port       int
	dedupKey   string
	outbound   map[string]any
	rewriteURI func(label string) string
	country    string
}

type failStats struct {
	timeoutErr   atomic.Int64
	tlsErr       atomic.Int64
	quicErr      atomic.Int64
	eofResetErr  atomic.Int64
	badStatusErr atomic.Int64
	otherErr     atomic.Int64
}

func (s *failStats) recordErr(err error) {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		s.timeoutErr.Add(1)
	case strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "handshake") || strings.Contains(msg, "unrecognized name"):
		s.tlsErr.Add(1)
	case strings.Contains(msg, "quic") || strings.Contains(msg, "crypto_error") || strings.Contains(msg, "application error"):
		s.quicErr.Add(1)
	case strings.Contains(msg, "eof") || strings.Contains(msg, "reset") || strings.Contains(msg, "broken pipe"):
		s.eofResetErr.Add(1)
	default:
		s.otherErr.Add(1)
	}
}

type config struct {
	singBoxBin    string
	sourcesFile   string
	targetSNI     string
	allowInsecure bool
	testURL       string
	maxTest       int
	ipinfoToken   string
}

func main() {
	startTime := time.Now()
	cfg := config{
		singBoxBin:    envStr("SINGBOX_BIN", "sing-box"),
		sourcesFile:   envStr("SOURCES_FILE", "sources.txt"),
		targetSNI:     cleanSNI(os.Getenv("TARGET_SNI")),
		allowInsecure: envBool("ALLOW_INSECURE", true),
		testURL:       envStr("TEST_URL", defaultTestURL),
		maxTest:       envInt("MAX_TEST", defaultMaxTest),
		ipinfoToken:   strings.TrimSpace(os.Getenv("IPINFO_TOKEN")),
	}

	sources, err := loadSources(cfg.sourcesFile)
	if err != nil || len(sources) == 0 {
		fmt.Fprintf(os.Stderr, "failed to load sources from %s: %v\n", cfg.sourcesFile, err)
		os.Exit(1)
	}
	fmt.Printf("Loaded %d feeds | filter=Hysteria2 (UDP/QUIC) | targetSNI=%q | allowInsecure=%v | maxTest=%d (0=all)\n",
		len(sources), cfg.targetSNI, cfg.allowInsecure, cfg.maxTest)

	t := time.Now()
	rawURIs := fetchAllSources(sources)
	fmt.Printf("Fetched %d raw Hy2 URI lines in %s\n", len(rawURIs), time.Since(t).Round(time.Millisecond))

	t = time.Now()
	nodes, obfsCount, hopCount := parseAndDedup(rawURIs, cfg)
	fmt.Printf("Parsed %d unique Hysteria2 configs (obfs=%d, port_hop=%d) in %s\n",
		len(nodes), obfsCount, hopCount, time.Since(t).Round(time.Millisecond))

	if len(nodes) == 0 {
		if err := writeOutputs(nil); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
			os.Exit(1)
		}
		return
	}

	rand.Shuffle(len(nodes), func(i, j int) { nodes[i], nodes[j] = nodes[j], nodes[i] })
	if cfg.maxTest > 0 && len(nodes) > cfg.maxTest {
		nodes = nodes[:cfg.maxTest]
	}

	t = time.Now()
	stats := &failStats{}
	working := testAllBatches(nodes, cfg, stats)
	fmt.Printf("Working Hysteria2 configs (strict HTTP 204): %d/%d in %s\n",
		len(working), len(nodes), time.Since(t).Round(time.Millisecond))
	fmt.Printf("Failure breakdown -> timeout=%d | eof/reset=%d | tls=%d | quic=%d | bad_status=%d | other=%d\n",
		stats.timeoutErr.Load(), stats.eofResetErr.Load(), stats.tlsErr.Load(), stats.quicErr.Load(), stats.badStatusErr.Load(), stats.otherErr.Load())

	if len(working) > 0 {
		t = time.Now()
		fmt.Printf("Resolving country codes for %d working Hy2 configs...\n", len(working))
		resolveCountries(working, cfg.ipinfoToken)
		fmt.Printf("Country lookup completed in %s\n", time.Since(t).Round(time.Millisecond))
		sort.Slice(working, func(i, j int) bool {
			if working[i].country != working[j].country {
				return working[i].country < working[j].country
			}
			if working[i].host != working[j].host {
				return working[i].host < working[j].host
			}
			return working[i].port < working[j].port
		})
	}

	if err := writeOutputs(working); err != nil {
		fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Saved hy2-working.txt and hy2-working-base64.txt | total runtime: %s\n",
		time.Since(startTime).Round(time.Millisecond))
}

func envStr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func isValidHost(host string) bool {
	return host != "" && !strings.ContainsAny(host, " \t\r\n/\\,;?@#")
}

func cleanSNI(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t\r\n/\\,;%") {
		return ""
	}
	return s
}

func lastLine(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			return line
		}
	}
	return fallback
}

func loadSources(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	return out, nil
}

func fetchAllSources(sources []string) []string {
	client := &http.Client{Timeout: fetchTimeout}
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var all []string

	for _, src := range sources {
		wg.Add(1)
		go func(rawURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			req, err := http.NewRequest(http.MethodGet, rawURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "hy2-config-tester/1.0")
			resp, err := client.Do(req)
			if err != nil {
				fmt.Printf("  [skip] %s (%v)\n", rawURL, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				fmt.Printf("  [skip] %s (HTTP %d)\n", rawURL, resp.StatusCode)
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes))
			if err != nil {
				return
			}
			uris := extractHy2URIs(string(body))
			fmt.Printf("  [ok]   %s -> %d Hy2 URIs\n", rawURL, len(uris))
			mu.Lock()
			all = append(all, uris...)
			mu.Unlock()
		}(src)
	}
	wg.Wait()
	return all
}

func extractHy2URIs(body string) []string {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}
	if uris := scanLines(body); len(uris) > 0 {
		return uris
	}
	// If the feed is plain text containing non-Hy2 schemes, avoid base64 decoding.
	if strings.Contains(body, "://") {
		return nil
	}
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, body)
	if decoded, err := decodeBase64Flexible(compact); err == nil {
		return scanLines(string(decoded))
	}
	return nil
}

func scanLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "hysteria2://") || strings.HasPrefix(low, "hy2://") {
			out = append(out, line)
		}
	}
	return out
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func parseAndDedup(lines []string, cfg config) ([]*node, int, int) {
	seen := make(map[string]bool)
	var out []*node
	obfsCount := 0
	hopCount := 0

	for _, line := range lines {
		n, hasObfs, hasHop := parseHysteria2(line, cfg)
		if n == nil {
			continue
		}
		if seen[n.dedupKey] {
			continue
		}
		seen[n.dedupKey] = true
		if hasObfs {
			obfsCount++
		}
		if hasHop {
			hopCount++
		}
		out = append(out, n)
	}
	return out, obfsCount, hopCount
}

func parsePortSpec(spec string) (singlePort int, serverPorts []string, normMPort string, ok bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 443, nil, "", true
	}
	var mParts []string
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		sep := ""
		if strings.Contains(tok, "-") {
			sep = "-"
		} else if strings.Contains(tok, ":") {
			sep = ":"
		}
		if sep != "" {
			aStr, bStr, _ := strings.Cut(tok, sep)
			a, errA := strconv.Atoi(strings.TrimSpace(aStr))
			b, errB := strconv.Atoi(strings.TrimSpace(bStr))
			if errA != nil || errB != nil || a < 1 || b > 65535 || a > b {
				return 0, nil, "", false
			}
			if singlePort == 0 {
				singlePort = a
			}
			serverPorts = append(serverPorts, fmt.Sprintf("%d:%d", a, b))
			mParts = append(mParts, fmt.Sprintf("%d-%d", a, b))
			continue
		}
		p, err := strconv.Atoi(tok)
		if err != nil || p < 1 || p > 65535 {
			return 0, nil, "", false
		}
		if singlePort == 0 {
			singlePort = p
		}
		serverPorts = append(serverPorts, fmt.Sprintf("%d:%d", p, p))
		mParts = append(mParts, strconv.Itoa(p))
	}
	if singlePort == 0 {
		return 0, nil, "", false
	}
	if len(mParts) == 1 && !strings.Contains(mParts[0], "-") {
		return singlePort, nil, "", true
	}
	return singlePort, serverPorts, strings.Join(mParts, ","), true
}

func parseHysteria2(raw string, cfg config) (*node, bool, bool) {
	low := strings.ToLower(raw)
	var rest string
	switch {
	case strings.HasPrefix(low, "hysteria2://"):
		rest = raw[len("hysteria2://"):]
	case strings.HasPrefix(low, "hy2://"):
		rest = raw[len("hy2://"):]
	default:
		return nil, false, false
	}

	if idx := strings.IndexByte(rest, '#'); idx != -1 {
		rest = rest[:idx]
	}
	var rawQuery string
	if idx := strings.IndexByte(rest, '?'); idx != -1 {
		rawQuery = rest[idx+1:]
		rest = rest[:idx]
	}
	if idx := strings.IndexByte(rest, '/'); idx != -1 {
		rest = rest[:idx]
	}

	atIdx := strings.LastIndexByte(rest, '@')
	if atIdx == -1 {
		return nil, false, false
	}
	rawAuth := rest[:atIdx]
	hostPort := rest[atIdx+1:]
	pass, err := url.PathUnescape(rawAuth)
	if err != nil {
		pass = rawAuth
	}
	if pass == "" {
		return nil, false, false
	}

	var host, portPart string
	if strings.HasPrefix(hostPort, "[") {
		end := strings.IndexByte(hostPort, ']')
		if end == -1 {
			return nil, false, false
		}
		host = strings.TrimSpace(hostPort[1:end])
		after := hostPort[end+1:]
		if strings.HasPrefix(after, ":") {
			portPart = after[1:]
		}
	} else if colon := strings.IndexByte(hostPort, ':'); colon != -1 {
		host = strings.TrimSpace(hostPort[:colon])
		portPart = hostPort[colon+1:]
	} else {
		host = strings.TrimSpace(hostPort)
	}
	if !isValidHost(host) {
		return nil, false, false
	}

	q, _ := url.ParseQuery(rawQuery)

	singlePort, serverPorts, normMPort, ok := parsePortSpec(portPart)
	if !ok {
		return nil, false, false
	}
	if mp := strings.TrimSpace(q.Get("mport")); mp != "" {
		if mpSingle, mpRanges, mpNorm, mpOK := parsePortSpec(mp); mpOK && len(mpRanges) > 0 {
			singlePort = mpSingle
			serverPorts = mpRanges
			normMPort = mpNorm
		}
	}

	hasHop := len(serverPorts) > 0
	ob := map[string]any{
		"type":                  "hysteria2",
		"server":                host,
		"password":              pass,
		"disable_chrome_parrot": true, // avoids false handshake failures on Ed25519 certs
	}
	if hasHop {
		ob["server_ports"] = serverPorts
	} else {
		ob["server_port"] = singlePort
	}

	hasObfs := false
	obfsType := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	obfsPass := strings.TrimSpace(q.Get("obfs-password"))
	if obfsPass == "" {
		obfsPass = strings.TrimSpace(q.Get("obfs_password"))
	}
	switch obfsType {
	case "", "none":
		obfsType = ""
	case "salamander", "gecko":
		if obfsPass == "" {
			return nil, false, false
		}
		ob["obfs"] = map[string]any{
			"type":     obfsType,
			"password": obfsPass,
		}
		hasObfs = true
	default:
		return nil, false, false
	}

	origSNI := cleanSNI(q.Get("sni"))
	if origSNI == "" {
		origSNI = cleanSNI(q.Get("peer"))
	}
	var useSNI string
	if cfg.targetSNI != "" {
		useSNI = cfg.targetSNI
	} else if origSNI != "" {
		useSNI = origSNI
	} else if net.ParseIP(host) == nil {
		useSNI = host
	}

	rawInsec := strings.ToLower(strings.TrimSpace(q.Get("insecure")))
	insecure := rawInsec == "1" || rawInsec == "true" || cfg.allowInsecure
	tlsObj := map[string]any{
		"enabled":  true,
		"insecure": insecure,
	}
	if useSNI != "" {
		tlsObj["server_name"] = useSNI
	}
	ob["tls"] = tlsObj

	// Build clean canonical hysteria2:// URI for maximum client compatibility.
	var authEncoded string
	if u, p, hasColon := strings.Cut(pass, ":"); hasColon {
		authEncoded = url.UserPassword(u, p).String()
	} else {
		authEncoded = url.User(pass).String()
	}
	hostFmt := host
	if strings.Contains(host, ":") {
		hostFmt = "[" + host + "]"
	}
	outQ := url.Values{}
	if useSNI != "" {
		outQ.Set("sni", useSNI)
	}
	if insecure {
		outQ.Set("insecure", "1")
	} else {
		outQ.Set("insecure", "0")
	}
	if hasObfs {
		outQ.Set("obfs", obfsType)
		outQ.Set("obfs-password", obfsPass)
	}
	if hasHop && normMPort != "" {
		outQ.Set("mport", normMPort)
	}
	if pin := strings.TrimSpace(q.Get("pinSHA256")); pin != "" {
		outQ.Set("pinSHA256", pin)
	}

	baseURI := fmt.Sprintf("hysteria2://%s@%s:%d/?%s", authEncoded, hostFmt, singlePort, outQ.Encode())
	dedupKey := fmt.Sprintf("hy2|%s|%d|%s|%s|%s|%s",
		strings.ToLower(host), singlePort, normMPort, pass, obfsType, obfsPass)

	return &node{
		host:     host,
		port:     singlePort,
		dedupKey: dedupKey,
		outbound: ob,
		rewriteURI: func(label string) string {
			u := url.URL{Fragment: label}
			return baseURI + u.String()
		},
	}, hasObfs, hasHop
}

func testAllBatches(nodes []*node, cfg config, stats *failStats) []*node {
	var batches [][]*node
	for i := 0; i < len(nodes); i += defaultBatchSize {
		end := i + defaultBatchSize
		if end > len(nodes) {
			end = len(nodes)
		}
		batches = append(batches, nodes[i:end])
	}

	portSlots := make(chan int, portSlotCount)
	for i := 0; i < portSlotCount; i++ {
		portSlots <- i
	}

	var working []*node
	var mu sync.Mutex
	var tested atomic.Int64
	var wg sync.WaitGroup
	sem := make(chan struct{}, batchConcurrency)

	for idx, batch := range batches {
		wg.Add(1)
		go func(bIdx int, items []*node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			slot := <-portSlots
			defer func() { portSlots <- slot }()

			portStart := baseListenPort + slot*portStride
			passed := runBatch(bIdx, len(batches), items, portStart, cfg, stats)
			done := tested.Add(int64(len(items)))
			fmt.Printf("Progress: %d/%d tested | batch passed: %d\n", done, len(nodes), len(passed))

			if len(passed) > 0 {
				mu.Lock()
				working = append(working, passed...)
				mu.Unlock()
			}
		}(idx, batch)
	}
	wg.Wait()
	return working
}

func runBatch(batchIdx, totalBatches int, items []*node, portStart int, cfg config, stats *failStats) []*node {
	valid, dropped := filterValidConfigs(items, portStart, cfg.singBoxBin)
	if dropped > 0 {
		fmt.Printf("  [batch %d/%d] dropped %d invalid config(s) via sing-box check\n", batchIdx+1, totalBatches, dropped)
	}
	if len(valid) == 0 {
		return nil
	}
	return execValidatedGroup(batchIdx, totalBatches, valid, portStart, cfg, stats, 0)
}

func execValidatedGroup(batchIdx, totalBatches int, items []*node, portStart int, cfg config, stats *failStats, depth int) []*node {
	if len(items) == 0 {
		return nil
	}
	passed, started, errMsg := runSingBoxGroup(items, portStart, cfg, stats)
	if started {
		return passed
	}
	fmt.Printf("  [batch %d/%d] runtime start failed (%d nodes): %s\n", batchIdx+1, totalBatches, len(items), errMsg)
	if len(items) <= 20 || depth >= 2 {
		return nil
	}
	mid := len(items) / 2
	left := execValidatedGroup(batchIdx, totalBatches, items[:mid], portStart, cfg, stats, depth+1)
	right := execValidatedGroup(batchIdx, totalBatches, items[mid:], portStart+mid, cfg, stats, depth+1)
	return append(left, right...)
}

func filterValidConfigs(items []*node, portStart int, bin string) ([]*node, int) {
	if len(items) == 0 {
		return nil, 0
	}
	if ok, _ := singBoxCheck(items, portStart, bin); ok {
		return items, 0
	}
	if len(items) == 1 {
		return nil, 1
	}
	mid := len(items) / 2
	left, ld := filterValidConfigs(items[:mid], portStart, bin)
	right, rd := filterValidConfigs(items[mid:], portStart+mid, bin)
	return append(left, right...), ld + rd
}

func singBoxCheck(items []*node, portStart int, bin string) (bool, string) {
	rawJSON, err := buildSingBoxConfig(items, portStart)
	if err != nil {
		return false, err.Error()
	}
	tmpPath, err := writeTempConfig(rawJSON)
	if err != nil {
		return false, err.Error()
	}
	defer os.Remove(tmpPath)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "check", "-c", tmpPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return false, lastLine(stderr.String(), err.Error())
	}
	return true, ""
}

func buildSingBoxConfig(items []*node, portStart int) ([]byte, error) {
	inbounds := make([]map[string]any, 0, len(items))
	outbounds := make([]map[string]any, 0, len(items)+1)
	rules := make([]map[string]any, 0, len(items))

	for i, item := range items {
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         inTag,
			"listen":      "127.0.0.1",
			"listen_port": portStart + i,
		})
		obCopy := make(map[string]any, len(item.outbound)+1)
		for k, v := range item.outbound {
			obCopy[k] = v
		}
		obCopy["tag"] = outTag
		outbounds = append(outbounds, obCopy)
		rules = append(rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": outTag,
		})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	sbCfg := map[string]any{
		"log": map[string]any{"level": "fatal"},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "udp", "tag": "dns-direct", "server": "1.1.1.1"},
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "dns-direct",
			"rules":                   rules,
			"final":                   "direct",
		},
	}
	return json.Marshal(sbCfg)
}

func writeTempConfig(rawJSON []byte) (string, error) {
	tmp, err := os.CreateTemp("", "singbox-hy2-*.json")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(rawJSON); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func runSingBoxGroup(items []*node, portStart int, cfg config, stats *failStats) ([]*node, bool, string) {
	if len(items) == 0 {
		return nil, true, ""
	}
	rawJSON, err := buildSingBoxConfig(items, portStart)
	if err != nil {
		return nil, false, err.Error()
	}
	tmpPath, err := writeTempConfig(rawJSON)
	if err != nil {
		return nil, false, err.Error()
	}
	defer os.Remove(tmpPath)

	cmd := exec.Command(cfg.singBoxBin, "run", "-c", tmpPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, false, err.Error()
	}

	exited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-exited
	}()

	firstAddr := fmt.Sprintf("127.0.0.1:%d", portStart)
	lastAddr := fmt.Sprintf("127.0.0.1:%d", portStart+len(items)-1)
	ready := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			fallback := "process exited early"
			if waitErr != nil {
				fallback = waitErr.Error()
			}
			return nil, false, lastLine(stderr.String(), fallback)
		default:
		}
		c1, err1 := net.DialTimeout("tcp", firstAddr, 80*time.Millisecond)
		if err1 == nil {
			c1.Close()
			if firstAddr == lastAddr {
				ready = true
				break
			}
			c2, err2 := net.DialTimeout("tcp", lastAddr, 80*time.Millisecond)
			if err2 == nil {
				c2.Close()
				ready = true
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ready {
		return nil, false, "timed out waiting for local listener ports"
	}

	var passed []*node
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, item := range items {
		wg.Add(1)
		go func(idx int, n *node) {
			defer wg.Done()
			if !checkConfigWorks(portStart+idx, cfg.testURL, stats) {
				return
			}
			mu.Lock()
			passed = append(passed, n)
			mu.Unlock()
		}(i, item)
	}
	wg.Wait()
	return passed, true, ""
}

func checkConfigWorks(localPort int, testURL string, stats *failStats) bool {
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", localPort))
	if err != nil {
		stats.otherErr.Add(1)
		return false
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   proxyTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer tr.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), proxyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		stats.otherErr.Add(1)
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		stats.recordErr(err)
		return false
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		stats.badStatusErr.Add(1)
		return false
	}
	return true
}

func resolveCountries(nodes []*node, ipinfoToken string) {
	uniqueHosts := make(map[string]string)
	var hosts []string
	for _, n := range nodes {
		if _, exists := uniqueHosts[n.host]; !exists {
			uniqueHosts[n.host] = ""
			hosts = append(hosts, n.host)
		}
	}

	var hostMu sync.Mutex
	var hostWG sync.WaitGroup
	hostSem := make(chan struct{}, 25)
	for _, h := range hosts {
		hostWG.Add(1)
		go func(host string) {
			defer hostWG.Done()
			hostSem <- struct{}{}
			defer func() { <-hostSem }()
			ip := resolveIP(host)
			hostMu.Lock()
			uniqueHosts[host] = ip
			hostMu.Unlock()
		}(h)
	}
	hostWG.Wait()

	byIP := make(map[string][]*node)
	var ips []string
	for _, n := range nodes {
		ip := uniqueHosts[n.host]
		if ip == "" {
			n.country = "UN"
			continue
		}
		if _, exists := byIP[ip]; !exists {
			ips = append(ips, ip)
		}
		byIP[ip] = append(byIP[ip], n)
	}

	client := &http.Client{Timeout: 8 * time.Second}
	results := make(map[string]string, len(ips))
	var pendingBatch []string

	if ipinfoToken != "" {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 20)
		for _, ip := range ips {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				cc := lookupIPInfo(client, addr, ipinfoToken)
				mu.Lock()
				if cc != "" {
					results[addr] = cc
				} else {
					pendingBatch = append(pendingBatch, addr)
				}
				mu.Unlock()
			}(ip)
		}
		wg.Wait()
	} else {
		pendingBatch = ips
	}

	for i := 0; i < len(pendingBatch); i += 100 {
		end := i + 100
		if end > len(pendingBatch) {
			end = len(pendingBatch)
		}
		for ip, cc := range lookupIPAPIBatch(client, pendingBatch[i:end]) {
			results[ip] = cc
		}
	}

	for ip, group := range byIP {
		cc := results[ip]
		if cc == "" {
			cc = "UN"
		}
		for _, n := range group {
			n.country = cc
		}
	}
}

func resolveIP(host string) string {
	if parsed := net.ParseIP(host); parsed != nil {
		return parsed.String()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	for _, ip := range ips {
		if ip4 := ip.IP.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return ips[0].IP.String()
}

func lookupIPInfo(client *http.Client, ip, ipinfoToken string) string {
	endpoint := fmt.Sprintf("https://api.ipinfo.io/lite/%s?token=%s", url.PathEscape(ip), url.QueryEscape(ipinfoToken))
	resp, err := client.Get(endpoint)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var res struct {
		CountryCode string `json:"country_code"`
	}
	if json.NewDecoder(resp.Body).Decode(&res) == nil && len(res.CountryCode) == 2 {
		return strings.ToUpper(res.CountryCode)
	}
	return ""
}

func lookupIPAPIBatch(client *http.Client, ips []string) map[string]string {
	out := make(map[string]string, len(ips))
	payload, err := json.Marshal(ips)
	if err != nil {
		return out
	}
	resp, err := client.Post(
		"http://ip-api.com/batch?fields=status,query,countryCode",
		"application/json",
		strings.NewReader(string(payload)),
	)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out
	}
	var rows []struct {
		Status      string `json:"status"`
		Query       string `json:"query"`
		CountryCode string `json:"countryCode"`
	}
	if json.NewDecoder(resp.Body).Decode(&rows) != nil {
		return out
	}
	for _, r := range rows {
		if r.Status == "success" && len(r.CountryCode) == 2 {
			out[r.Query] = strings.ToUpper(r.CountryCode)
		}
	}
	return out
}

func writeOutputs(nodes []*node) error {
	lines := make([]string, 0, len(nodes))
	counts := make(map[string]int)
	for _, n := range nodes {
		cc := n.country
		if cc == "" {
			cc = "UN"
		}
		counts[cc]++
		label := fmt.Sprintf("%s HY2 %02d", cc, counts[cc])
		lines = append(lines, n.rewriteURI(label))
	}
	plain := strings.Join(lines, "\n")
	if len(lines) > 0 {
		plain += "\n"
	}
	if err := os.WriteFile("hy2-working.txt", []byte(plain), 0644); err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(plain))
	return os.WriteFile("hy2-working-base64.txt", []byte(b64), 0644)
}
