// SPDX-License-Identifier: AGPL-3.0-or-later

// Command kinfold is the Kinfold server and its operator's command line.
//
//	kinfold serve --url https://kinfold.example.org [--listen 127.0.0.1:8080] [--data DIR]
//	              [--tls-cert FILE --tls-key FILE] [--trusted-proxy ADDRESS,…] [--no-clock-check]
//	              [--relay https://relay.example] [--push-hosts HOST,…] [--push-hosts-only]
//	              [--no-webpush] [--search http://127.0.0.1:2322]
//	              [--apple-team TEAM_ID --apple-app BUNDLE_ID [--apple-sandbox FILE] [--apple-production FILE]]
//
// serve keeps everything in DIR: the server key (server.key), the Web Push key (vapid.key),
// the database (kinfold.db, with its -wal and -shm files), the map files (tiles/), the admin
// socket (admin.sock) and the lock that keeps a second server and a restore out (kinfold.lock). Apple push keys, for an iOS app the family builds itself, stay
// where the operator keeps them.
//
//	kinfold setup [--expires 24h]                 print a setup code for the first phone
//	kinfold token create [--expires 168h]         a registration token
//	kinfold token list | token revoke ID
//	kinfold settings [--member-tokens on|off] [--web-devices on|off] [--presence-devices on|off] [--web-tile-ranges on|off]
//	kinfold limits | limits set NAME N | limits reset NAME    the rate limits of API.md §3
//	kinfold operator add|remove ACCOUNT_ID
//	kinfold repair start [--hours 72] | repair end
//	kinfold status                                health: clock, disk, streams, pushes, relay, last backup
//	kinfold backup FILE                           the database (a snapshot) and the keys, as a tar archive
//	kinfold backup FOLDER [--keep 14]             the same under a dated name; keep only the newest 14 there
//	kinfold restore FILE                          with the server stopped: put a backup in place, in repair mode
//	kinfold accounts | circles                    what the server knows of them: IDs, kinds, counts, days
//	kinfold account nickname ID NAME | account remove ID
//	kinfold device nickname ID NAME | device remove ID
//	kinfold region add ID FILE [--name NAME]      offer a PMTiles region for download
//	kinfold region list | region remove ID
//	kinfold coarse set FILE | coarse remove       the share viewer's map, zoom 13 at most
//	kinfold admin login [--console http://127.0.0.1:8090]   a one-time link to the web console (kinfold-web)
//
// Every command but serve talks to the running server through the admin socket in the data
// directory (DIR/admin.sock), which only the server's user can open.
package main

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
)

const defaultData = "/var/lib/kinfold"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage())
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "kinfold:", err)
		os.Exit(1)
	}
}

func run(cmd string, args []string) error {
	switch cmd {
	case "serve":
		return serve(args)
	case "restore":
		return restore(args)
	case "help", "-h", "--help":
		fmt.Print(usage())
		return nil
	}
	return operate(append([]string{cmd}, args...))
}

// usage lists the commands.
func usage() string {
	var b strings.Builder
	b.WriteString("usage:\n  kinfold serve --url https://YOUR.SERVER [flags; kinfold serve --help lists them]\n  kinfold restore FILE [--hours 72]\n")
	for _, name := range slices.Sorted(maps.Keys(commands)) {
		b.WriteString("  " + strings.TrimSpace("kinfold "+name+" "+commands[name].usage) + "\n")
	}
	b.WriteString("Each takes --data DIR, the server's data directory, " + defaultData + " if left out.\n")
	return b.String()
}
