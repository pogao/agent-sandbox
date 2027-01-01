package seatbelt

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"syscall"
)

// BusyPorts finds the TCP ports that are in use on this machine, by trying to
// bind each one. It never listens and never connects, so no service notices.
//
// Asking the kernel for a list does not work: on macOS 27 netstat and the
// sysctl behind it return an empty list, and no error, to descendants of
// programs without a proper signature, which includes anything Go builds.
func BusyPorts() ([]int, error) {
	const last = 65535
	workers := runtime.GOMAXPROCS(0)
	found := make([][]int, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for port := 1 + w; port <= last; port += workers {
				busy, err := inUse(port)
				if err != nil {
					errs[w] = err
					return
				}
				if busy {
					found[w] = append(found[w], port)
				}
			}
		})
	}
	wg.Wait()
	ports := slices.Concat(found...)
	slices.Sort(ports)
	return ports, errors.Join(errs...)
}

// PortInUse says whether some program has a TCP port, or it cannot be told.
func PortInUse(port int) bool {
	busy, err := inUse(port)
	return busy || err != nil
}

// inUse tries both families. A single socket for both would be faster, and does
// not see a program that shares its port.
func inUse(port int) (bool, error) {
	v4, err := bindFails(syscall.AF_INET, &syscall.SockaddrInet4{Port: port})
	if v4 || err != nil {
		return v4, err
	}
	return bindFails(syscall.AF_INET6, &syscall.SockaddrInet6{Port: port})
}

func bindFails(family int, addr syscall.Sockaddr) (bool, error) {
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM, 0)
	if err != nil {
		return false, fmt.Errorf("checking which ports are in use: %w", err)
	}
	defer syscall.Close(fd)
	if family == syscall.AF_INET6 {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); err != nil {
			return false, err
		}
	}
	// Any failure, not only "address in use", means this run could not have
	// opened the port itself.
	return syscall.Bind(fd, addr) != nil, nil
}
