package main

import (
	"fmt"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// CallSite is a resolved sync.Pool Get or Put call site.
type CallSite struct {
	File     string
	Line     int
	Op       string // "Get" or "Put"
	TypeName string // concrete type, if statically resolvable

	// Filled by resolveOffsets
	VA         uint64 // virtual address from DWARF
	FileOffset uint64 // file offset for uprobe attachment
}

func findPoolCallSites(patterns []string) ([]CallSite, error) {
	cfg := &packages.Config{
		Mode: packages.NeedName |
			packages.NeedFiles |
			packages.NeedCompiledGoFiles |
			packages.NeedImports |
			packages.NeedDeps |
			packages.NeedTypes |
			packages.NeedSyntax |
			packages.NeedTypesInfo,
	}

	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	for _, p := range pkgs {
		for _, e := range p.Errors {
			fmt.Printf("package error: %v\n", e)
		}
	}

	prog, _ := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()

	fset := prog.Fset
	var sites []CallSite

	for fn := range ssautil.AllFunctions(prog) {
		for _, block := range fn.Blocks {
			for _, instr := range block.Instrs {
				site, ok := extractPoolCallSite(fset, instr)
				if ok {
					sites = append(sites, site)
				}
			}
		}
	}

	return sites, nil
}

func extractPoolCallSite(fset *token.FileSet, instr ssa.Instruction) (CallSite, bool) {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return CallSite{}, false
	}

	callee := call.Common().StaticCallee()
	if callee == nil {
		return CallSite{}, false
	}

	if !isSyncPoolMethod(callee) {
		return CallSite{}, false
	}

	op := callee.Name()
	if op != "Get" && op != "Put" {
		return CallSite{}, false
	}

	pos := instr.Pos()
	if !pos.IsValid() {
		return CallSite{}, false
	}
	position := fset.Position(pos)

	typeName := "(unknown)"
	switch op {
	case "Put":
		typeName = resolvePutType(call)
	case "Get":
		typeName = resolveGetType(instr)
	}

	return CallSite{
		File:     position.Filename,
		Line:     position.Line,
		Op:       op,
		TypeName: typeName,
	}, true
}

func isSyncPoolMethod(fn *ssa.Function) bool {
	recv := fn.Signature.Recv()
	if recv == nil {
		return false
	}
	ptr, ok := recv.Type().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := ptr.Elem().(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	return obj.Pkg() != nil && obj.Pkg().Path() == "sync" && obj.Name() == "Pool"
}

// resolvePutType finds the concrete type being boxed into interface{} for Put.
// Args layout: [receiver *sync.Pool, value interface{}]
func resolvePutType(call ssa.CallInstruction) string {
	args := call.Common().Args
	if len(args) < 2 {
		return "(unknown)"
	}
	// Most common: a MakeInterface wrapping the concrete value at the call site.
	if mi, ok := args[1].(*ssa.MakeInterface); ok {
		return mi.X.Type().String()
	}
	// Value is already an interface (e.g. passed through from caller).
	return args[1].Type().String()
}

// resolveGetType follows the result of Get() to find its type assertion.
func resolveGetType(instr ssa.Instruction) string {
	val, ok := instr.(ssa.Value)
	if !ok {
		return "(unknown)"
	}
	refs := val.Referrers()
	if refs == nil {
		return "(no referrers)"
	}
	for _, ref := range *refs {
		switch r := ref.(type) {
		case *ssa.TypeAssert:
			return r.AssertedType.String()
		case *ssa.Extract:
			return r.Type().String()
		}
	}
	return "interface{} (not asserted)"
}
