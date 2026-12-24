// engineb_gosym_map extracts Go function/source-line metadata from a stripped Go ELF.
package main

import (
	"debug/elf"
	"debug/gosym"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	binary := flag.String("binary", "", "path to the ARM64 ELF")
	outDir := flag.String("out", "", "output directory")
	flag.Parse()
	if *binary == "" || *outDir == "" {
		fmt.Fprintln(os.Stderr, "usage: engineb_gosym_map --binary FILE --out DIR")
		os.Exit(2)
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		panic(err)
	}
	f, err := elf.Open(*binary)
	if err != nil {
		panic(err)
	}
	defer f.Close()

	pcln := f.Section(".gopclntab")
	text := f.Section(".text")
	if pcln == nil || text == nil {
		panic("ELF is missing .gopclntab or .text")
	}
	pclnData, err := pcln.Data()
	if err != nil {
		panic(err)
	}
	table, err := gosym.NewTable(nil, gosym.NewLineTable(pclnData, text.Addr))
	if err != nil {
		panic(err)
	}

	functionFile, err := os.Create(filepath.Join(*outDir, "function-map.txt"))
	if err != nil {
		panic(err)
	}
	defer functionFile.Close()
	lineFile, err := os.Create(filepath.Join(*outDir, "source-line-map.tsv"))
	if err != nil {
		panic(err)
	}
	defer lineFile.Close()

	fmt.Fprintln(functionFile, "# start\tend\tfunction\tentry_file\tentry_line")
	fmt.Fprintln(lineFile, "# function\tpc_start\tpc_end\tsource_file\tsource_line")
	functionCount := 0
	lineSpanCount := 0

	for _, fn := range table.Funcs {
		name := fn.Name
		file, line, _ := table.PCToLine(fn.Entry)
		fmt.Fprintf(functionFile, "0x%x\t0x%x\t%s\t%s\t%d\n",
			fn.Entry, fn.End, name, file, line)
		functionCount++

		isTarget := strings.Contains(name, "/xq.") ||
			strings.Contains(file, "/dnstt-client/sc_xq_client.go") ||
			strings.Contains(file, "/xq/") ||
			strings.Contains(file, "/noise.")
		if !isTarget {
			continue
		}

		var spanFile string
		var spanLine int
		var spanStart uint64
		for pc := fn.Entry; pc < fn.End; pc += 4 {
			currentFile, currentLine, _ := table.PCToLine(pc)
			if pc == fn.Entry {
				spanFile, spanLine, spanStart = currentFile, currentLine, pc
				continue
			}
			if currentFile != spanFile || currentLine != spanLine {
				if spanFile != "" && spanLine > 0 {
					fmt.Fprintf(lineFile, "%s\t0x%x\t0x%x\t%s\t%d\n",
						name, spanStart, pc, spanFile, spanLine)
					lineSpanCount++
				}
				spanFile, spanLine, spanStart = currentFile, currentLine, pc
			}
		}
		if spanFile != "" && spanLine > 0 {
			fmt.Fprintf(lineFile, "%s\t0x%x\t0x%x\t%s\t%d\n",
				name, spanStart, fn.End, spanFile, spanLine)
			lineSpanCount++
		}
	}

	fmt.Printf("Recovered Go functions: %d\n", functionCount)
	fmt.Printf("XQ/Noise/client source-line spans: %d\n", lineSpanCount)
	fmt.Printf("Function map: %s\n", filepath.Join(*outDir, "function-map.txt"))
	fmt.Printf("Source line map: %s\n", filepath.Join(*outDir, "source-line-map.tsv"))
}
