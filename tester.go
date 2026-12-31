package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type M = map[string]any

type Result struct {
	Link, Country string
	Latency       time.Duration
}

const (
	perCountry = 15
	workers    = 30
	timeout    = 20 * time.Second
)

func decode(s string) (string, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	b, err := base64.RawStdEncoding.DecodeString(s)
	return string(b), err
}

func first(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func transport(kind, path, host, service string) (M, error) {
	switch kind {
	case "", "tcp", "raw":
		return nil, nil
	case "ws":
		t := M{"type": "ws", "path": first(path, "/")}
		if host != "" {
			t["headers"] = M{"Host": host}
		}
		return t, nil
	case "grpc":
		return M{"type": "grpc", "service_name": service}, nil
	case "httpupgrade":
		return M{"type": "httpupgrade", "path": path, "host": host}, nil
	}
	return nil, fmt.Errorf("unsupported transport %s", kind)
}

// parse turns a share link into a sing-box outbound.
func parse(link string) (M, error) {
	if rest, ok := strings.CutPrefix(link, "vmess://"); ok {
		raw, err := decode(rest)
		if err != nil {
			return nil, err
		}
		var v M
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			return nil, err
		}
		get := func(k string) string {
			if v[k] == nil {
				return ""
			}
			return fmt.Sprint(v[k])
		}
		port, err := strconv.Atoi(get("port"))
		if err != nil {
			return nil, err
		}
		aid, _ := strconv.Atoi(get("aid"))
		out := M{"type": "vmess", "server": get("add"), "server_port": port,
			"uuid": get("id"), "alter_id": aid, "security": first(get("scy"), "auto")}
		if get("tls") == "tls" {
			out["tls"] = M{"enabled": true, "server_name": first(get("sni"), get("host"), get("add"))}
		}
		t, err := transport(get("net"), get("path"), get("host"), get("path"))
		if t != nil {
			out["transport"] = t
		}
		return out, err
	}

	u, err := url.Parse(link)
	if err != nil || u.User == nil {
		return nil, fmt.Errorf("bad link")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil, err
	}
	q := u.Query()
	out := M{"server": u.Hostname(), "server_port": port}
	tls := M{"enabled": true, "server_name": first(q.Get("sni"), q.Get("host"), u.Hostname())}
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
		tls["insecure"] = true
	}

	switch u.Scheme {
	case "vless":
		out["type"], out["uuid"] = "vless", u.User.Username()
		if f := q.Get("flow"); f != "" {
			out["flow"] = f
		}
		sec := q.Get("security")
		if sec == "reality" {
			tls["reality"] = M{"enabled": true, "public_key": q.Get("pbk"), "short_id": q.Get("sid")}
		}
		if sec == "reality" || q.Get("fp") != "" {
			tls["utls"] = M{"enabled": true, "fingerprint": first(q.Get("fp"), "chrome")}
		}
		if sec == "tls" || sec == "reality" {
			out["tls"] = tls
		}
	case "trojan":
		out["type"], out["password"] = "trojan", u.User.Username()
		out["tls"] = tls
	case "hysteria2", "hy2":
		out["type"], out["password"] = "hysteria2", u.User.String()
		if p, err := url.PathUnescape(u.User.String()); err == nil {
			out["password"] = p
		}
		if o := q.Get("obfs"); o != "" {
			out["obfs"] = M{"type": o, "password": q.Get("obfs-password")}
		}
		out["tls"] = tls
		return out, nil
	case "ss":
		method, pass := u.User.Username(), ""
		if p, ok := u.User.Password(); ok {
			pass = p
		} else {
			d, err := decode(method)
			if err != nil {
				return nil, err
			}
			method, pass, _ = strings.Cut(d, ":")
		}
		if q.Get("plugin") != "" {
			return nil, fmt.Errorf("plugin unsupported")
		}
		out["type"], out["method"], out["password"] = "shadowsocks", method, pass
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported scheme")
	}
	t, err := transport(q.Get("type"), q.Get("path"), q.Get("host"), q.Get("serviceName"))
	if t != nil {
		out["transport"] = t
	}
	return out, err
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// test starts sing-box for one link and checks the exit country through it.
func test(dir string, id int, link string) (Result, error) {
	res := Result{Link: link}
	out, err := parse(link)
	if err != nil {
		return res, err
	}
	port, err := freePort()
	if err != nil {
		return res, err
	}
	cfg, _ := json.Marshal(M{
		"log":       M{"disabled": true},
		"inbounds":  []M{{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}},
		"outbounds": []M{out},
	})
	file := filepath.Join(dir, fmt.Sprintf("%d.json", id))
	if err := os.WriteFile(file, cfg, 0600); err != nil {
		return res, err
	}
	defer os.Remove(file)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sing-box", "run", "-c", file)
	if err := cmd.Start(); err != nil {
		return res, err
	}
	defer func() { cancel(); cmd.Wait() }()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		time.Sleep(50 * time.Millisecond)
	}

	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "socks5", Host: addr}),
		DisableKeepAlives: true,
	}}
	// Try a second service: some proxies cannot reach Cloudflare's own sites.
	for _, check := range checks {
		req, _ := http.NewRequestWithContext(ctx, "GET", check, nil)
		start := time.Now()
		resp, e := client.Do(req)
		if e != nil {
			err = e
			continue
		}
		res.Latency = time.Since(start)
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if c := country(string(body)); resp.StatusCode == 200 && c != "" {
			res.Country = c
			return res, nil
		}
		err = fmt.Errorf("no country from %s: %s", check, resp.Status)
	}
	return res, err
}

var checks = []string{
	"https://www.cloudflare.com/cdn-cgi/trace",
	"http://ip-api.com/line/?fields=countryCode",
}

// country reads a two-letter code from either check service.
func country(body string) string {
	for _, l := range strings.Fields(body) {
		if c, ok := strings.CutPrefix(l, "loc="); ok {
			return c
		}
	}
	if c := strings.TrimSpace(body); len(c) == 2 {
		return c
	}
	return ""
}

func lines(text string) []string {
	if d, err := decode(strings.Join(strings.Fields(text), "")); err == nil && strings.Contains(d, "://") {
		text = d
	}
	return strings.Fields(text)
}

// load reads links from every subscription URL in sources.txt.
func load() ([]string, error) {
	// sources.txt is optional: the last working list is always re-tested too.
	data, err := os.ReadFile("sources.txt")
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	old, err := os.ReadFile("v2ray-working-plain.txt")
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	seen := map[string]bool{}
	var links []string
	add := func(text string) {
		for _, l := range lines(text) {
			key, _, _ := strings.Cut(l, "#")
			if strings.Contains(l, "://") && !seen[key] {
				seen[key] = true
				links = append(links, l)
			}
		}
	}
	add(string(old))
	for _, src := range strings.Fields(string(data)) {
		resp, err := client.Get(src)
		if err != nil {
			fmt.Println("skip source:", err)
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			fmt.Println("skip source:", src, resp.Status)
			continue
		}
		add(string(body))
	}
	return links, nil
}

func balance(results []Result, limit int) []Result {
	sort.Slice(results, func(i, j int) bool { return results[i].Latency < results[j].Latency })
	count := map[string]int{}
	var out []Result
	for _, r := range results {
		if count[r.Country] < limit {
			out = append(out, r)
			count[r.Country]++
		}
	}
	return out
}

func run() error {
	if _, err := exec.LookPath("sing-box"); err != nil {
		return err
	}
	links, err := load()
	if err != nil {
		return err
	}
	fmt.Println("links loaded:", len(links))
	dir, err := os.MkdirTemp("", "v2")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []Result
		failed  = map[string]int{}
	)
	jobs := make(chan int)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				r, err := test(dir, i, links[i])
				mu.Lock()
				if err == nil {
					results = append(results, r)
				} else {
					// Group by the last part of the error, without addresses.
					msg := err.Error()
					failed[msg[strings.LastIndex(msg, ": ")+1:]]++
				}
				mu.Unlock()
			}
		}()
	}
	for i := range links {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	fmt.Println("failures:", failed)

	// Keep the old lists if a bad run finds nothing.
	if len(results) == 0 {
		return fmt.Errorf("0 of %d links worked", len(links))
	}
	var all, hy []string
	byCountry := map[string]int{}
	for _, r := range balance(results, perCountry) {
		all = append(all, r.Link)
		byCountry[r.Country]++
		if strings.HasPrefix(r.Link, "hy") {
			hy = append(hy, r.Link)
		}
	}
	fmt.Println("tested:", len(links), "working:", len(results), "kept:", byCountry)
	plain := strings.Join(all, "\n") + "\n"
	// V2ray.txt holds every working link, fastest first.
	var every []string
	for _, r := range results { // already sorted by balance
		every = append(every, r.Link)
	}
	for name, content := range map[string]string{
		"V2ray.txt":                strings.Join(every, "\n") + "\n",
		"v2ray-working-plain.txt":  plain,
		"v2ray-working-base64.txt": base64.StdEncoding.EncodeToString([]byte(plain)),
		"hysteria2.txt":            strings.Join(hy, "\n") + "\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0644); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
}
