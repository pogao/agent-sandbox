package main

import (
	"fmt"

	"github.com/pogao/agent-sandbox/internal/accesslog"
	"github.com/pogao/agent-sandbox/internal/backend/seatbelt"
)

const compileUsage = "policy compile --policy FILE [--overlay FILE]... [--workspace DIR] [--log denied|actions|all]"

func policyCompile(args []string) error {
	fs := newFlags()
	file := fs.String("policy", "", "")
	ws := fs.String("workspace", "", "")
	logFlag := fs.String("log", "", "")
	var overlays list
	fs.Var(&overlays, "overlay", "")
	if _, err := parse(fs, compileUsage, args); err != nil {
		return err
	}
	level, err := logLevel(*logFlag, false)
	if err != nil {
		return err
	}
	p, err := loadPolicy(*file, *ws, overlays...)
	if err != nil {
		return err
	}
	fmt.Print(seatbelt.Compile(p, seatbelt.Options{Tag: "asbx-example", ReportAllows: level == accesslog.All, ReportActions: level == accesslog.Actions}))
	return nil
}
