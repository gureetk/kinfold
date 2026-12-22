// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gureetk/kinfold/server/internal/admin"
	"github.com/gureetk/kinfold/server/internal/datadir"
	"github.com/gureetk/kinfold/server/internal/qr"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// command is one of the operator's commands, which talk to the running server through its admin
// socket.
type command struct {
	usage string // what follows the name: values in capitals, then flags
	// values is how many the command takes.
	values int
	// set defines the command's own flags and returns what it does once they are read, with the
	// values it was given.
	set func(*flag.FlagSet) func(c client, v []string) error
}

// commands are all of them, by their name of one word or two.
var commands = map[string]command{
	"setup":            {"[--expires 24h]", 0, setup},
	"token create":     {"[--expires 168h]", 0, createToken},
	"token list":       {"", 0, plain(listTokens)},
	"token revoke":     {"ID", 1, plain(revokeToken)},
	"settings":         {"[--member-tokens on|off] [--web-devices on|off] [--presence-devices on|off] [--web-tile-ranges on|off]", 0, settings},
	"limits":           {"", 0, plain(showLimits)},
	"limits set":       {"NAME N", 2, plain(setLimit)},
	"limits reset":     {"NAME", 1, plain(resetLimit)},
	"operator add":     {"ACCOUNT_ID", 1, plain(setOperator("PUT"))},
	"operator remove":  {"ACCOUNT_ID", 1, plain(setOperator("DELETE"))},
	"repair start":     {"[--hours 72]", 0, startRepair},
	"repair end":       {"", 0, plain(endRepair)},
	"status":           {"", 0, plain(status)},
	"backup":           {"FILE | backup FOLDER [--keep 14]", 1, backup},
	"accounts":         {"", 0, plain(accounts)},
	"circles":          {"", 0, plain(circles)},
	"account nickname": {"ID NAME", 2, plain(nickname("/accounts/"))},
	"account remove":   {"ID", 1, plain(remove("/accounts/"))},
	"device nickname":  {"ID NAME", 2, plain(nickname("/devices/"))},
	"device remove":    {"ID", 1, plain(remove("/devices/"))},
	"region add":       {"ID FILE [--name NAME]", 2, addRegion},
	"region list":      {"", 0, plain(listRegions)},
	"region remove":    {"ID", 1, plain(remove("/regions/"))},
	"coarse set":       {"FILE", 1, plain(setCoarse)},
	"coarse remove":    {"", 0, plain(removeCoarse)},
	"admin login":      {"[--console http://127.0.0.1:8090]", 0, login},
}

// plain is for a command without flags of its own.
func plain(run func(client, []string) error) func(*flag.FlagSet) func(client, []string) error {
	return func(*flag.FlagSet) func(client, []string) error { return run }
}

// find names the command that args begin with, and returns what follows its name.
func find(args []string) (name string, rest []string, ok bool) {
	for _, n := range []int{2, 1} {
		if len(args) < n {
			continue
		}
		name = strings.Join(args[:n], " ")
		if _, ok := commands[name]; ok {
			return name, args[n:], true
		}
	}
	return "", nil, false
}

// operate runs one of the operator's commands. It refuses what the command has no use for: an
// operator who writes "settings member-tokens on" would otherwise believe that they changed it.
func operate(args []string) error {
	name, rest, ok := find(args)
	if !ok {
		return errors.New("there is no such command; kinfold alone lists them")
	}
	cmd := commands[name]
	usage := strings.TrimSpace("usage: kinfold " + name + " " + cmd.usage)
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the error says it
	data := fs.String("data", defaultData, "data directory of the running server")
	run := cmd.set(fs)
	v, err := words(fs, rest)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Println(usage + "\n\nAll of these take --data DIR too, the running server's data directory (" + defaultData + ").")
		return nil
	} else if err != nil {
		return fmt.Errorf("%w; %s", err, usage)
	}
	if len(v) > cmd.values {
		return fmt.Errorf("%s has no use for %q; %s", name, v[cmd.values], usage)
	} else if len(v) < cmd.values {
		return errors.New(usage)
	}
	return run(client{filepath.Join(*data, datadir.Socket)}, v)
}

// words parses args for a command: its values, such as the ID in "operator add ID", and fs's
// flags among them. A word that starts with a dash is a flag only if fs defines it, so that an
// ID whose base64url begins with "-", as 1 in 64 do, stays an ID. Words after the flags are
// values too; after them, one that starts with a dash needs "--" before it.
func words(fs *flag.FlagSet, args []string) ([]string, error) {
	isFlag := func(arg string) bool {
		if arg == "--" {
			return true
		}
		if !strings.HasPrefix(arg, "-") {
			return false
		}
		name, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		return name == "h" || name == "help" || fs.Lookup(name) != nil
	}
	var values []string
	for len(args) > 0 && !isFlag(args[0]) {
		values, args = append(values, args[0]), args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return append(values, fs.Args()...), nil
}

// ---- the admin socket ----

// client calls the admin socket at a path.
type client struct{ socket string }

// call makes a request with a JSON body, or none if in is nil, and reads the answer into out,
// unless that is nil. An answer that refuses is an error with what it says.
func (c client) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://admin"+path, body)
	if err != nil {
		return err
	}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", c.socket)
	}
	resp, err := (&http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return fmt.Errorf("is the server running? %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var refused struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &refused)
		return fmt.Errorf("%s: %s", resp.Status, refused.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// object is an answer that is a JSON object, and one of a list of them.
type object = map[string]any

// ---- setup codes and tokens ----

// life reads --expires, which only the server's default may leave out.
func life(fs *flag.FlagSet) func() (uint64, error) {
	d := fs.Duration("expires", 0, "how long the token or setup code works")
	return func() (uint64, error) {
		given := false
		fs.Visit(func(f *flag.Flag) { given = given || f.Name == "expires" })
		if given && *d < time.Millisecond {
			return 0, errors.New("--expires is how long it works from now, such as 48h")
		}
		return uint64(d.Milliseconds()), nil
	}
}

func setup(fs *flag.FlagSet) func(client, []string) error {
	expires := life(fs)
	return func(c client, _ []string) error {
		ms, err := expires()
		if err != nil {
			return err
		}
		var out object
		if err := c.call("POST", "/setup", object{"expires_in_ms": ms}, &out); err != nil {
			return err
		}
		code, _ := out["code"].(string)
		if qrCode, err := qr.Encode([]byte(code), qr.M); err == nil && isTerminal(os.Stdout) {
			fmt.Printf("Setup code for the first phone. Scan it in the app:\n\n%s\nor enter it:\n\n  %s\n\n", qrCode.Terminal(), code)
		} else {
			fmt.Printf("Setup code for the first phone (scan it in the app, or enter it):\n\n  %s\n\n", code)
		}
		fmt.Printf("Server:       %v\nFingerprint:  %v\nExpires at:   %v\n", out["server_url"], out["fingerprint"], when(out["expires_at"]))
		fmt.Println("\nA phone set up from this code knows the server's key. One set up by typing the address shows the\n" +
			"fingerprint instead: compare it with the one above before you trust it.")
		// Invites only bring new phones in when the server mints them a registration token.
		var settings object
		if err := c.call("GET", "/settings", nil, &settings); err == nil && settings["member_tokens"] == false {
			fmt.Println("\nInvites from the family's phones won't work for new phones until you turn on member tokens:\n\n" +
				"  kinfold settings --member-tokens on")
		}
		return nil
	}
}

func createToken(fs *flag.FlagSet) func(client, []string) error {
	expires := life(fs)
	return func(c client, _ []string) error {
		ms, err := expires()
		if err != nil {
			return err
		}
		var out object
		if err := c.call("POST", "/tokens", object{"expires_in_ms": ms}, &out); err != nil {
			return err
		}
		fmt.Printf("%v\n(id %v, expires %v)\n", out["token"], out["token_id"], when(out["expires_at"]))
		return nil
	}
}

func listTokens(c client, _ []string) error {
	var list []object
	if err := c.call("GET", "/tokens", nil, &list); err != nil {
		return err
	}
	for _, t := range list {
		fmt.Printf("%v  expires %v  spent %v  invite %v\n", t["token_id"], when(t["expires_at"]), t["spent"], t["invite"] != nil)
	}
	return nil
}

func revokeToken(c client, v []string) error {
	return c.call("DELETE", "/tokens/"+neturl.PathEscape(v[0]), nil, nil)
}

// ---- settings and limits ----

func settings(fs *flag.FlagSet) func(client, []string) error {
	change := object{}
	onOff := func(flagName, setting, usage string) {
		fs.Func(flagName, "on or off: "+usage, func(s string) error {
			if s != "on" && s != "off" {
				return errors.New("use on or off")
			}
			change[setting] = s == "on"
			return nil
		})
	}
	onOff("member-tokens", "member_tokens", "admins may mint registration tokens with invites")
	onOff("web-devices", "web_devices", "web devices may be registered")
	onOff("presence-devices", "presence_devices", "Home Assistant installs, which see only who is home, may be registered")
	onOff("web-tile-ranges", "web_tile_ranges", "web devices may read map regions in parts, which shows the server what they look at")
	return func(c client, _ []string) error {
		method, in := "GET", any(nil)
		if len(change) > 0 {
			method, in = "PATCH", change
		}
		var out object
		if err := c.call(method, "/settings", in, &out); err != nil {
			return err
		}
		fmt.Printf("member tokens %v, web devices %v, Home Assistant %v, web tile ranges %v, repair until %v\n", out["member_tokens"],
			out["web_devices"], out["presence_devices"], out["web_tile_ranges"], when(out["repair_until"]))
		return nil
	}
}

func showLimits(c client, _ []string) error { return printLimits(c, "GET", nil) }

func setLimit(c client, v []string) error {
	n, err := strconv.Atoi(v[1])
	if err != nil || n < 1 {
		return errors.New("a limit is a whole number from 1 to 1,000,000")
	}
	return printLimits(c, "PATCH", object{v[0]: n})
}

func resetLimit(c client, v []string) error { return printLimits(c, "PATCH", object{v[0]: 0}) }

func printLimits(c client, method string, in any) error {
	var out struct {
		InForce object `json:"in_force"`
		Set     object `json:"set"`
	}
	if err := c.call(method, "/limits", in, &out); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(out.InForce)) {
		mark := ""
		if _, ok := out.Set[name]; ok {
			mark = "  (set)"
		}
		fmt.Printf("%-24s %v%s\n", name, out.InForce[name], mark)
	}
	return nil
}

func setOperator(method string) func(client, []string) error {
	return func(c client, v []string) error {
		if _, err := wire.DecodeB64u(v[0]); err != nil {
			return errors.New("account IDs are base64url")
		}
		return c.call(method, "/operators/"+v[0], nil, nil)
	}
}

// ---- health, backups and repair mode ----

func startRepair(fs *flag.FlagSet) func(client, []string) error {
	hours := fs.Uint64("hours", admin.MaxRepairHours, "how long repair mode lasts, at most 72 hours")
	return func(c client, _ []string) error {
		var out object
		if err := c.call("POST", "/repair", object{"hours": *hours}, &out); err != nil {
			return err
		}
		fmt.Printf("repair mode until %v\n", when(out["repair_until"]))
		return nil
	}
}

func endRepair(c client, _ []string) error { return c.call("DELETE", "/repair", nil, nil) }

func backup(fs *flag.FlagSet) func(client, []string) error {
	keep := fs.Int("keep", 0, "with a folder: how many backups to keep there, the newest; the older ones are deleted")
	return func(c client, v []string) error {
		path, err := filepath.Abs(v[0])
		if err != nil {
			return err
		}
		var out struct {
			File    string  `json:"file"`
			Size    float64 `json:"size"`
			At      any     `json:"at"`
			Deleted int     `json:"deleted"`
		}
		if err := c.call("POST", "/backup", object{"file": path, "keep": *keep}, &out); err != nil {
			return err
		}
		fmt.Printf("%s: %.1f MB, the database as of %v and the server's keys. Keep it as safe as the keys.\n", out.File, out.Size/1e6, when(out.At))
		if out.Deleted > 0 {
			fmt.Printf("Deleted %d older backups; the newest %d stay.\n", out.Deleted, *keep)
		}
		return nil
	}
}

func status(c client, _ []string) error {
	var out object
	if err := c.call("GET", "/status", nil, &out); err != nil {
		return err
	}
	up, _ := out["uptime_ms"].(float64)
	fmt.Printf("server key fingerprint: %v\n", out["fingerprint"])
	fmt.Printf("up %v, clock synchronized: %v\n", time.Duration(up)*time.Millisecond, out["clock_synced"])
	if free, ok := out["free_disk"].(float64); ok {
		fmt.Printf("free disk: %.1f GB\n", free/1e9)
	}
	fmt.Printf("streams open: %v, pushes in flight: %v, link mailboxes: %v\n", out["streams"], out["pushes_in_flight"], out["link_mailboxes"])
	if r, ok := out["relay_reachable"].(bool); ok {
		fmt.Printf("relay reachable: %v\n", r)
	}
	apple, _ := out["apple"].([]any)
	for _, a := range apple {
		k, _ := a.(object)
		last := "no push yet"
		if answer, ok := k["last_answer"].(string); ok {
			last = "last push " + when(k["last_at"]) + ", " + answer
		}
		fmt.Printf("Apple %v key %v: %s\n", k["environment"], k["key_id"], last)
	}
	fmt.Printf("repair mode until: %v\nlast backup: %v\n", when(out["repair_until"]), when(out["last_backup_at"]))
	return nil
}

// ---- accounts, devices and circles ----

var kindNames = map[int]string{1: "phone", 2: "tablet", 3: "web", 5: "recovery kit", 6: "home assistant"}

func accounts(c client, _ []string) error {
	var list []object
	if err := c.call("GET", "/accounts", nil, &list); err != nil {
		return err
	}
	for _, a := range list {
		op := ""
		if a["operator"] == true {
			op = "  operator"
		}
		fmt.Printf("%v  %q  %v circles  since %v%s\n", a["account_id"], a["nickname"], a["circles"], a["created_day"], op)
		devices, _ := a["devices"].([]any)
		for _, d := range devices {
			m, _ := d.(object)
			kind, _ := m["kind"].(float64)
			fmt.Printf("    %v  %-14s %q  last seen %v\n", m["device_id"], kindNames[int(kind)], m["nickname"], m["last_seen_day"])
		}
	}
	return nil
}

func circles(c client, _ []string) error {
	var list []object
	if err := c.call("GET", "/circles", nil, &list); err != nil {
		return err
	}
	for _, c := range list {
		closed := ""
		if c["closed"] == true {
			closed = "  closed"
		}
		fmt.Printf("%v  %v members, %v devices, %v log entries, since %v%s\n", c["circle_id"], c["members"], c["devices"],
			c["entries"], c["created_day"], closed)
	}
	return nil
}

func nickname(path string) func(client, []string) error {
	return func(c client, v []string) error {
		return c.call("PATCH", path+neturl.PathEscape(v[0]), object{"nickname": v[1]}, nil)
	}
}

func remove(path string) func(client, []string) error {
	return func(c client, v []string) error { return c.call("DELETE", path+neturl.PathEscape(v[0]), nil, nil) }
}

// ---- maps ----

func listRegions(c client, _ []string) error {
	var out struct {
		Regions []object `json:"regions"`
		Coarse  object   `json:"coarse"`
	}
	if err := c.call("GET", "/regions", nil, &out); err != nil {
		return err
	}
	for _, r := range out.Regions {
		printMap(r)
	}
	if out.Coarse != nil {
		printMap(out.Coarse)
	} else {
		fmt.Println("no coarse archive: shared links show positions as text")
	}
	return nil
}

func addRegion(fs *flag.FlagSet) func(client, []string) error {
	name := fs.String("name", "", "the region's name, as apps show it; its ID if left out")
	return func(c client, v []string) error {
		return putMap(c, "/regions/"+neturl.PathEscape(v[0]), v[1], *name)
	}
}

func setCoarse(c client, v []string) error { return putMap(c, "/coarse", v[0], "") }

// putMap has the server copy a map file in, which takes a while for a region.
func putMap(c client, where, file, name string) error {
	path, err := filepath.Abs(file)
	if err != nil {
		return err
	}
	var out object
	if err := c.call("PUT", where, object{"file": path, "name": name}, &out); err != nil {
		return err
	}
	printMap(out)
	return nil
}

func removeCoarse(c client, _ []string) error { return c.call("DELETE", "/coarse", nil, nil) }

// printMap prints a region or the coarse archive as the admin socket describes it.
func printMap(m object) {
	size, _ := m["size"].(float64)
	sum, _ := m["sha256"].(string)
	fmt.Printf("%v  %q  %.1f MB  zoom %v to %v  sha256 %.16s…  updated %v\n", m["id"], m["name"], size/1e6, m["minzoom"],
		m["maxzoom"], sum, when(m["updated_at"]))
}

// ---- the web console ----

func login(fs *flag.FlagSet) func(client, []string) error {
	console := fs.String("console", "http://127.0.0.1:8090", "the web console's address, as the browser reaches it")
	return func(c client, _ []string) error {
		base, err := consoleBase(*console)
		if err != nil {
			return err
		}
		var out object
		if err := c.call("POST", "/console/links", nil, &out); err != nil {
			return err
		}
		fmt.Printf("Open this link in a browser by %v. It works once, and the session it opens lasts 4 hours at most:\n\n  %s/login?code=%v\n\n",
			when(out["expires_at"]), base, out["code"])
		fmt.Println("kinfold-web must be running. Over SSH, forward its port first, such as: ssh -L 8090:127.0.0.1:8090 SERVER")
		return nil
	}
}

// consoleBase is the web console's address without a trailing slash: http or https, a host, no
// path, query or fragment.
func consoleBase(s string) (string, error) {
	u, err := neturl.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("--console is the console's address, such as http://127.0.0.1:8090")
	}
	return u.Scheme + "://" + u.Host, nil
}

// ---- printing ----

// isTerminal says whether f is a terminal, where a QR code can be drawn.
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func when(v any) string {
	ms, ok := v.(float64)
	if !ok || ms == 0 {
		return "-"
	}
	return time.UnixMilli(int64(ms)).UTC().Format(time.RFC3339)
}
