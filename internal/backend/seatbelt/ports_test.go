//go:build darwin

package seatbelt

import (
	"net"
	"slices"
	"testing"
)

func TestBusyPortsFindsEveryListener(t *testing.T) {
	var want []int
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0", "0.0.0.0:0", "[::]:0"} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		want = append(want, l.Addr().(*net.TCPAddr).Port)
	}
	got, err := BusyPorts()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range want {
		if !slices.Contains(got, p) {
			t.Errorf("port %d is in use but not in the list of %d", p, len(got))
		}
	}
}

func BenchmarkBusyPorts(b *testing.B) {
	for b.Loop() {
		BusyPorts()
	}
}
