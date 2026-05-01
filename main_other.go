//go:build !(linux && amd64)

package main

import (
	"flag"
	"fmt"
	"log"
	"strings"
)

func main() {
	binaryFlag := flag.String("binary", "", "path to instrumented Go binary (must have DWARF)")
	pkgFlag := flag.String("pkg", ".", "comma-separated package patterns to analyze")
	flag.Parse()

	if *binaryFlag == "" {
		log.Fatal("-binary required")
	}

	pkgPatterns := strings.Split(*pkgFlag, ",")

	// SSA analysis runs cross-platform.
	fmt.Println("==> Analyzing source...")
	sites, err := findPoolCallSites(pkgPatterns)
	if err != nil {
		log.Fatalf("SSA: %v", err)
	}
	fmt.Printf("Found %d sync.Pool call sites:\n", len(sites))
	for _, s := range sites {
		fmt.Printf("    %-4s %-40s %s:%d\n", s.Op, s.TypeName, s.File, s.Line)
	}

	fmt.Println("\neBPF uprobe attachment requires linux/amd64.")
	fmt.Println("Build and run on Linux to attach probes.")
}
