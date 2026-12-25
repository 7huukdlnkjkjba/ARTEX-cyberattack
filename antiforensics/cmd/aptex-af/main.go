// aptex-af is the deployable command-line front end for the antiforensics
// package. It applies the techniques to the current process / host and
// prints JSON results.
package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func emit(v any, ok bool) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(string(b))
	if ok {
		return 0
	}
	return 1
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	os.Exit(run(os.Args[1], os.Args[2:]))
}
