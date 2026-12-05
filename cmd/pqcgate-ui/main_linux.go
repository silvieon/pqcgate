//go:build linux

// Command pqcgate-ui, on Linux, is the small native helper of the desktop app
// (the app itself is Python + libadwaita, in ui/). The packages install it as
// /usr/libexec/pqcgate-ui/pqcgate-ui-helper. The app runs it:
//
//   - through pkexec (polkit), as root, to read or replace the system config
//     /etc/pqcgate/pqcgate.yaml and to enable, start or stop the service;
//   - as the user, to write a self-signed certificate for a per-user config.
//
// As root it only ever writes /etc/pqcgate/pqcgate.yaml (after the gateway's
// own check) and a self-signed pair in /etc/pqcgate, whatever it is asked.
package main

import (
	"encoding/json"
	"fmt"
	"os"
)

var version = "dev"

const usage = `usage:
  pqcgate-ui-helper read                     print the system config (root)
  pqcgate-ui-helper job FILE                 run a job file, print the result as JSON (root)
  pqcgate-ui-helper selfsigned CERT KEY HOST write a self-signed certificate (as the user)
  pqcgate-ui-helper version`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "read":
		if err := needRoot(); err != nil {
			return fail(err)
		}
		b, err := os.ReadFile(systemConfig)
		if err != nil {
			return fail(err)
		}
		os.Stdout.Write(b)
		return 0
	case "job":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, usage)
			return 2
		}
		res := runJob(args[1])
		out, _ := json.Marshal(res)
		fmt.Println(string(out))
		if !res.OK {
			return 1
		}
		return 0
	case "selfsigned":
		if len(args) != 4 {
			fmt.Fprintln(os.Stderr, usage)
			return 2
		}
		if os.Geteuid() == 0 {
			return fail(fmt.Errorf("as root, use a job: it writes the pair in %s", dataDir))
		}
		if err := writeSelfSigned(args[1], args[2], args[3]); err != nil {
			return fail(err)
		}
		return 0
	case "version", "-v", "--version":
		fmt.Println("pqcgate-ui-helper", version)
		return 0
	}
	fmt.Fprintln(os.Stderr, usage)
	return 2
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "pqcgate-ui-helper:", err)
	return 1
}
