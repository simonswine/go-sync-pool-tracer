package main

import (
	"debug/dwarf"
	"debug/elf"
	"fmt"
	"io"
	"strings"
)

func resolveOffsets(binaryPath string, sites []CallSite) ([]CallSite, error) {
	f, err := elf.Open(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("open ELF: %w", err)
	}
	defer f.Close()

	d, err := f.DWARF()
	if err != nil {
		return nil, fmt.Errorf("read DWARF: %w", err)
	}

	result := make([]CallSite, len(sites))
	copy(result, sites)

	for i := range result {
		va, err := findPC(d, result[i].File, result[i].Line)
		if err != nil {
			fmt.Printf("  warn: no PC for %s:%d: %v\n", result[i].File, result[i].Line, err)
			continue
		}
		off, err := vaToFileOffset(f, va)
		if err != nil {
			fmt.Printf("  warn: VA→offset failed 0x%x: %v\n", va, err)
			continue
		}
		result[i].VA = va
		result[i].FileOffset = off
	}

	return result, nil
}

// findPC scans DWARF line tables for the first IsStmt entry matching file:line.
func findPC(d *dwarf.Data, filename string, line int) (uint64, error) {
	r := d.Reader()
	for {
		entry, err := r.Next()
		if err != nil {
			return 0, err
		}
		if entry == nil {
			break
		}
		if entry.Tag != dwarf.TagCompileUnit {
			r.SkipChildren()
			continue
		}

		lr, err := d.LineReader(entry)
		if err != nil || lr == nil {
			continue
		}

		var le dwarf.LineEntry
		for {
			if err := lr.Next(&le); err == io.EOF {
				break
			} else if err != nil {
				break
			}
			if !le.IsStmt {
				continue
			}
			if le.Line == line && matchFilename(le.File.Name, filename) {
				return le.Address, nil
			}
		}
	}
	return 0, fmt.Errorf("not found")
}

// matchFilename handles absolute vs relative path mismatches between SSA and DWARF.
func matchFilename(dwarfPath, srcPath string) bool {
	if dwarfPath == srcPath {
		return true
	}
	if strings.HasSuffix(dwarfPath, srcPath) || strings.HasSuffix(srcPath, dwarfPath) {
		return true
	}
	// Basename fallback
	base := func(p string) string { return p[strings.LastIndex(p, "/")+1:] }
	db, sb := base(dwarfPath), base(srcPath)
	return db != "" && db == sb
}

// vaToFileOffset converts a virtual address to a file offset via ELF LOAD segments.
func vaToFileOffset(f *elf.File, va uint64) (uint64, error) {
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_LOAD {
			continue
		}
		if va >= prog.Vaddr && va < prog.Vaddr+prog.Filesz {
			return va - prog.Vaddr + prog.Off, nil
		}
	}
	return 0, fmt.Errorf("VA 0x%x not in any LOAD segment", va)
}
