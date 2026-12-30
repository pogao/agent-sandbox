package main

import (
	"fmt"

	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
)

const compileUsage = "policy compile --policy FILE [--overlay FILE]... [--workspace DIR]"

func policyCompile(args []string) error {
	fs := newFlags(compileUsage)
	file := fs.String("policy", "", "")
	ws := fs.String("workspace", "", "")
	var overlays list
	fs.Var(&overlays, "overlay", "")
	if _, err := parse(fs, compileUsage, args); err != nil {
		return err
	}
	doc, err := loadDocument(*file, overlays...)
	if err != nil {
		return err
	}
	dirs, err := currentDirs(*ws)
	if err != nil {
		return err
	}
	p, err := resolve(doc, dirs)
	if err != nil {
		return err
	}
	text, err := seatbelt.Compile(p, seatbelt.Options{Tag: "asbx-example"})
	if err != nil {
		return err
	}
	fmt.Print(text)
	return nil
}
