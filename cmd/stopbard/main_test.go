package main

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/NikhilSetiya/stopbar/internal/engine"
	"github.com/NikhilSetiya/stopbar/internal/gateway"
)

func TestRequireLoopbackUnlessAuth(t *testing.T) {
	// Without auth, only loopback is allowed.
	for addr, ok := range map[string]bool{
		"127.0.0.1:7777": true,
		"localhost:7777": true,
		"[::1]:7777":     true,
		"127.0.0.1:0":    true,
		":7777":          false, // all interfaces
		"0.0.0.0:7777":   false,
		"[::]:7777":      false,
		"10.0.0.5:7777":  false,
		"example.com:80": false,
		"127.0.0.1":      false, // no port
	} {
		if err := requireLoopbackUnlessAuth(addr, false); (err == nil) != ok {
			t.Errorf("no auth, %s: err=%v, want ok=%v", addr, err, ok)
		}
	}
	// With auth, a non-loopback address is allowed; a malformed one still isn't.
	if err := requireLoopbackUnlessAuth("0.0.0.0:7777", true); err != nil {
		t.Errorf("auth on, 0.0.0.0:7777 should be allowed: %v", err)
	}
	if err := requireLoopbackUnlessAuth("127.0.0.1", true); err == nil {
		t.Error("auth on, a port-less address should still be rejected")
	}
}

func TestLocalKeyProvidersAreDevOnly(t *testing.T) {
	for name, o := range map[string]devOpts{
		"decision key without -dev-world": {decisionKey: "k"},
		"wallet without -dev-world":       {wallet: "w"},
	} {
		if _, err := devEngine(o, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := devEngine(devOpts{world: "x.json", decisionKey: "same", wallet: "same"}, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "different files") {
		t.Errorf("same file for decision and wallet key: %v", err)
	}
}

// TestStoreTimeoutMustBeWellInsideTheReservationLifetime (CS-197): stopbard
// refuses a store timeout that is not positive or longer than a quarter of
// the reservation lifetime, so a reservation cannot lapse while its own
// evaluation waits for the disk. The defaults fit.
func TestStoreTimeoutMustBeWellInsideTheReservationLifetime(t *testing.T) {
	ttl := 60 * time.Second
	for st, ok := range map[time.Duration]bool{0: false, -time.Second: false, 5 * time.Second: true, 15 * time.Second: true, 15*time.Second + 1: false, time.Minute: false} {
		if err := validateStoreTimeout(st, ttl); (err == nil) != ok {
			t.Errorf("store timeout %s with %s reservations: err=%v, want ok=%v", st, ttl, err, ok)
		}
	}
	if err := validateStoreTimeout(gateway.DefaultStoreTimeout, engine.DefaultDecisionTTL); err != nil {
		t.Fatalf("the defaults do not fit: %v", err)
	}
}
