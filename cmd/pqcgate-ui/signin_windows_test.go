package main

import "testing"

func TestSignInCommand(t *testing.T) {
	const exe = `C:\Program Files\pqcgate\pqcgate-ui.exe`
	for _, s := range []signIn{{tray: true}, {tray: true, gateway: true}} {
		if got := parseSignIn(s.command(exe)); got != s {
			t.Errorf("%+v came back as %+v from %s", s, got, s.command(exe))
		}
	}
	// Written by 0.2.0-beta.6 and earlier: only the icon.
	if got := parseSignIn(`"` + exe + `" --tray`); got != (signIn{tray: true}) {
		t.Errorf("old entry: %+v", got)
	}
}

func TestSetupSignIn(t *testing.T) {
	for _, c := range []struct {
		ans  setupAnswers
		want signIn
	}{
		{setupAnswers{system: true, service: true, tray: true}, signIn{tray: true}}, // the service starts by itself
		{setupAnswers{service: true, tray: true}, signIn{tray: true, gateway: true}},
		{setupAnswers{tray: true}, signIn{tray: true}},
		{setupAnswers{service: true}, signIn{}},
	} {
		if got := c.ans.signIn(); got != c.want {
			t.Errorf("%+v: %+v, want %+v", c.ans, got, c.want)
		}
	}
}

func TestSignInStep(t *testing.T) {
	run := func(reachableAt int, service bool) (starts int) {
		left := signInChecks
		for i := 0; i < 20; i++ {
			var now bool
			if left, now = signInStep(left, i >= reachableAt, service); now {
				starts++
			}
		}
		return starts
	}
	if n := run(100, false); n != 1 {
		t.Errorf("nothing running: started %d times, want once", n)
	}
	if n := run(3, false); n != 0 {
		t.Errorf("another gateway came up: started %d", n)
	}
	if n := run(100, true); n != 0 {
		t.Errorf("service installed: started %d", n)
	}
	if left, now := signInStep(0, false, false); left != 0 || now {
		t.Error("started without --start-gateway")
	}
}
