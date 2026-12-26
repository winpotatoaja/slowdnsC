// inspect-go-pclntab prints Go function ranges from a stripped ELF executable.
// It intentionally emits only function names and addresses; no data sections,
// environment values, keys, or string contents are read.
package main

import (
	"debug/elf"
	"debug/gosym"
	"fmt"
	"os"
	"sort"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: inspect-go-pclntab <ELF>")
		os.Exit(2)
	}

	file, err := elf.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "open ELF:", err)
		os.Exit(1)
	}
	defer file.Close()

	pclnSection := file.Section(".gopclntab")
	textSection := file.Section(".text")
	if pclnSection == nil || textSection == nil {
		fmt.Fprintln(os.Stderr, "required Go ELF sections are missing")
		os.Exit(1)
	}

	pclnData, err := pclnSection.Data()
	if err != nil {
		fmt.Fprintln(os.Stderr, "read .gopclntab:", err)
		os.Exit(1)
	}

	textBase := textSection.Addr + 0x100
	fmt.Fprintf(os.Stderr, "go_text_base=%#x\n", textBase)
	lineTable := gosym.NewLineTable(pclnData, textBase)
	table, err := gosym.NewTable(nil, lineTable)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parse Go pclntab:", err)
		os.Exit(1)
	}

	functions := table.Funcs
	sort.Slice(functions, func(i, j int) bool {
		return functions[i].Entry < functions[j].Entry
	})
	for _, function := range functions {
		fmt.Printf("%#x %#x %s\n", function.Entry, function.End, function.Name)
	}
	fmt.Fprintf(os.Stderr, "go_functions=%d\n", len(functions))
}
