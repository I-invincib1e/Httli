package main

import (
	"os"

	"github.com/I-invincib1e/httli/cmd"
)

func main() {
	os.Exit(cmd.ExecuteWithCode(os.Args[1:]))
}
