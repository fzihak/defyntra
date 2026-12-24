//go:build linux

// Command powercut tests what a sudden loss of power does to a site. Only for
// disposable CI machines.
//
// A virtual machine runs snapshots, rewinds and undos while every write and
// every flush of its disk is logged. The disk is then rebuilt as it could have
// looked after losing power at many moments: everything before the last
// completed flush is there, and any part of the later writes may be missing.
// Each of these disks is mounted and must hold the promises of a rewind.
//
// Some more machines are simply killed.
package main

import (
	"fmt"
	"os"
)

func main() {
	var err error
	switch {
	case os.Getpid() == 1:
		guest() // never returns
	case len(os.Args) == 5 && os.Args[1] == "check":
		err = check(os.Args[2], os.Args[3], os.Args[4])
	case len(os.Args) == 5 && os.Args[1] == "run":
		err = run(os.Args[2], os.Args[3], os.Args[4])
	default:
		err = fmt.Errorf("usage: powercut run ext4|xfs KERNEL INITRAMFS")
	}
	if err != nil {
		fmt.Println("FAIL:", err)
		os.Exit(1)
	}
}
