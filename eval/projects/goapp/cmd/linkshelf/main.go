// Command linkshelf keeps bookmarks in a JSON file.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"example.com/linkshelf/internal/config"
	"example.com/linkshelf/internal/link"
	"example.com/linkshelf/internal/server"
	"example.com/linkshelf/internal/store"
)

const usage = `usage: linkshelf [-config FILE] COMMAND

  serve                    answer HTTP requests
  add URL [TITLE] [TAGS]   save a link
  list [TAG]               print links, newest first
  rm ID                    remove a link`

func main() {
	path := flag.String("config", "config.json", "settings file")
	flag.Usage = func() { fmt.Fprintln(os.Stderr, usage) }
	flag.Parse()
	if err := run(*path, flag.Args(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "linkshelf:", err)
		os.Exit(1)
	}
}

func run(configPath string, args []string, out io.Writer) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	shelf, err := store.Open(cfg.DataFile)
	if err != nil {
		return err
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch arg(0) {
	case "serve":
		log.Printf("listening on %s", cfg.Addr)
		return http.ListenAndServe(cfg.Addr, server.New(shelf, cfg.PageSize))
	case "add":
		l, err := link.New(arg(1), arg(2), arg(3), time.Now())
		if err != nil {
			return err
		}
		fmt.Fprintln(out, l.ID)
		return shelf.Add(l)
	case "list":
		links := shelf.All()
		if tag := strings.ToLower(arg(1)); tag != "" {
			links = shelf.ByTag(tag)
		}
		for _, l := range links {
			printLink(out, l)
		}
		return nil
	case "rm":
		return shelf.Delete(arg(1))
	}
	return fmt.Errorf("unknown command %q\n%s", arg(0), usage)
}

func printLink(out io.Writer, l link.Link) {
	fmt.Fprintf(out, "%s  %s  %s", l.Added.Format("2006-01-02"), l.Title, l.URL)
	if len(l.Tags) > 0 {
		fmt.Fprintf(out, "  [%s]", strings.Join(l.Tags, ", "))
	}
	fmt.Fprintln(out)
}
