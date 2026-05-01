//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 probe bpf/probe.c -- -I/usr/include/x86_64-linux-gnu

func main() {
	binaryFlag := flag.String("binary", "", "path to instrumented Go binary (must have DWARF)")
	pkgFlag := flag.String("pkg", ".", "comma-separated package patterns to analyze")
	flag.Parse()

	if *binaryFlag == "" {
		log.Fatal("-binary required")
	}

	pkgPatterns := strings.Split(*pkgFlag, ",")

	// 1. SSA analysis
	fmt.Println("==> Analyzing source...")
	sites, err := findPoolCallSites(pkgPatterns)
	if err != nil {
		log.Fatalf("SSA: %v", err)
	}
	fmt.Printf("Found %d sync.Pool call sites:\n", len(sites))
	for _, s := range sites {
		fmt.Printf("    %-4s %-40s %s:%d\n", s.Op, s.TypeName, s.File, s.Line)
	}

	// 2. DWARF → file offsets
	fmt.Println("\n==> Resolving binary offsets...")
	sites, err = resolveOffsets(*binaryFlag, sites)
	if err != nil {
		log.Fatalf("DWARF: %v", err)
	}

	// 3. Load BPF objects
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("rlimit: %v", err)
	}
	objs := probeObjects{}
	if err := loadProbeObjects(&objs, nil); err != nil {
		log.Fatalf("load BPF objects: %v", err)
	}
	defer objs.Close()

	ex, err := link.OpenExecutable(*binaryFlag)
	if err != nil {
		log.Fatalf("open executable: %v", err)
	}

	// VA → CallSite map for event decoding
	vaMap := make(map[uint64]*CallSite, len(sites))
	var probeLinks []link.Link

	fmt.Println("\n==> Attaching uprobes...")
	for i := range sites {
		cs := &sites[i]
		if cs.FileOffset == 0 {
			fmt.Printf("    skip (no offset): %s %s:%d\n", cs.Op, cs.File, cs.Line)
			continue
		}
		l, err := ex.Uprobe("", objs.UprobePool, &link.UprobeOptions{
			Offset: cs.FileOffset,
		})
		if err != nil {
			fmt.Printf("    uprobe error at 0x%x (%s:%d): %v\n", cs.FileOffset, cs.File, cs.Line, err)
			continue
		}
		probeLinks = append(probeLinks, l)
		vaMap[cs.VA] = cs
		fmt.Printf("    ok  %-4s %-40s %s:%d  (offset=0x%x)\n",
			cs.Op, cs.TypeName, cs.File, cs.Line, cs.FileOffset)
	}
	defer func() {
		for _, l := range probeLinks {
			l.Close()
		}
	}()

	if len(probeLinks) == 0 {
		log.Fatal("no uprobes attached — ensure binary has DWARF and was built with -gcflags='all=-N -l'")
	}

	// 4. Event loop
	rd, err := ringbuf.NewReader(objs.Rb)
	if err != nil {
		log.Fatalf("ringbuf reader: %v", err)
	}
	defer rd.Close()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		rd.Close()
	}()

	fmt.Printf("\nTracing... Ctrl-C to stop\n\n")
	fmt.Printf("%-8s %-5s %-40s %s\n", "PID", "OP", "TYPE", "SOURCE")

	type bpfEvent struct {
		Pid uint32
		Pad uint32
		IP  uint64
	}

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				break
			}
			log.Printf("read: %v", err)
			continue
		}

		var ev bpfEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			log.Printf("decode: %v", err)
			continue
		}

		// Try exact VA, then VA-1 (x86 uprobe IP can be off by one).
		cs := vaMap[ev.IP]
		if cs == nil {
			cs = vaMap[ev.IP-1]
		}

		if cs != nil {
			fmt.Printf("%-8d %-5s %-40s %s:%d\n",
				ev.Pid, cs.Op, cs.TypeName, cs.File, cs.Line)
		} else {
			fmt.Printf("%-8d %-5s %-40s ip=0x%x\n",
				ev.Pid, "?", "(unknown)", ev.IP)
		}
	}
}
