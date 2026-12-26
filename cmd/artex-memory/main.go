// Command artex-memory is the CLI for ARTEX's long-term cognitive memory.
//
// Human-readable Markdown plane + machine-optimizable indices:
//
//	artex-memory retain --bank operator --content "..."
//	artex-memory recall --bank operator --query "..."
//	artex-memory reflect --bank operator --query "..." [--page name]
//	artex-memory sleep --bank operator [--dry-run]
//	artex-memory feedback --bank operator --query "..." --useful id1,id2
//	artex-memory forget --bank operator [--query ...] [--dry-run]
//	artex-memory compress --bank operator [--dry-run]
//	artex-memory remember --bank operator --id <id>
//	artex-memory page --bank operator --name name
//	artex-memory export --bank operator
//	artex-memory stats --bank operator
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/memory"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	root := fs.String("root", "", "Markdown memory root (default: ARTEX_MEMORY_ROOT or os.TempDir()/artex-memory)")
	bank := fs.String("bank", "default", "memory bank id")
	content := fs.String("content", "", "content for retain")
	query := fs.String("query", "", "query for recall/reflect/feedback")
	source := fs.String("source", "", "source thread/task/message id")
	contextTag := fs.String("context", "", "retain context tag")
	limit := fs.Int("limit", 8, "recall limit")
	page := fs.String("page", "", "mental model page name")
	name := fs.String("name", "", "alias for -page on the page command")
	id := fs.String("id", "", "memory id for remember")
	question := fs.String("question", "", "page standing question")
	useful := fs.String("useful", "", "comma-separated useful memory IDs for feedback")
	dryRun := fs.Bool("dry-run", false, "preview memory sleep without writing")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(os.Args[2:])

	if *root == "" {
		*root = os.Getenv("ARTEX_MEMORY_ROOT")
	}
	if *root == "" {
		*root = memory.DefaultRoot
	}
	eng, err := memory.New(*root)
	if err != nil {
		fatal(err)
	}
	ctx := context.Background()
	switch cmd {
	case "retain":
		r, err := eng.Retain(ctx, memory.RetainRequest{
			Bank: *bank, Content: *content, Context: *contextTag, SourceID: *source,
		})
		if err != nil {
			fatal(err)
		}
		emit(r, *asJSON, r.String())
	case "recall":
		r, err := eng.Recall(ctx, memory.RecallRequest{Bank: *bank, Query: *query, Limit: *limit})
		if err != nil {
			fatal(err)
		}
		if *asJSON {
			emit(r, *asJSON, "")
			return
		}
		for i, h := range r.Hits {
			fmt.Printf("%d. [%s] score=%.4f via=%s id=%s\n   %s\n",
				i+1, h.Item.Kind, h.Score, h.Why, h.Item.ID, h.Item.Content)
		}
	case "reflect":
		r, err := eng.Reflect(ctx, memory.ReflectRequest{
			Bank: *bank, Query: *query, UpsertPage: *page, PageQuestion: *question,
		})
		if err != nil {
			fatal(err)
		}
		if *asJSON {
			emit(r, *asJSON, "")
			return
		}
		fmt.Println(r.Markdown)
	case "sleep":
		cfg := memory.DefaultSleepSettings()
		cfg.DryRun = *dryRun
		r, err := eng.Sleep(ctx, *bank, cfg)
		if err != nil {
			fatal(err)
		}
		emit(r, *asJSON, fmt.Sprintf("examined=%d exact=%d expired=%d near=%d borderline=%d observations=%d pages=%d",
			r.Examined, r.ExactDuplicates, r.Expired, r.NearDuplicates, r.Borderline, r.Observations, r.PagesRefreshed))
	case "feedback":
		w, err := eng.Feedback(*bank, *query, splitCSV(*useful))
		if err != nil {
			fatal(err)
		}
		emit(w, *asJSON, fmt.Sprintf("rounds=%d semantic=%.3f keyword=%.3f graph=%.3f temporal=%.3f",
			w.Rounds, w.Semantic, w.Keyword, w.Graph, w.Temporal))
	case "forget":
		r, err := eng.Forget(ctx, memory.ForgetOptions{
			Bank: *bank, Query: *query, DryRun: *dryRun,
		})
		if err != nil {
			fatal(err)
		}
		emit(r, *asJSON, fmt.Sprintf("forgotten=%d dry_run=%v threshold=%.3f", len(r.Forgotten), r.DryRun, r.Threshold))
	case "compress":
		r, err := eng.Compress(ctx, memory.CompressOptions{Bank: *bank, DryRun: *dryRun})
		if err != nil {
			fatal(err)
		}
		emit(r, *asJSON, fmt.Sprintf("groups=%d summaries=%d archived=%d dry_run=%v",
			r.Groups, len(r.Summaries), len(r.ArchivedIDs), r.DryRun))
	case "remember":
		r, err := eng.Remember(*bank, *id)
		if err != nil {
			fatal(err)
		}
		emit(r, *asJSON, fmt.Sprintf("id=%s strength=%.2f recall_count=%d", r.ID, r.Strength, r.RecallCount))
	case "page":
		pageName := *page
		if pageName == "" {
			pageName = *name
		}
		p, err := eng.GetPage(*bank, pageName)
		if err != nil {
			fatal(err)
		}
		emit(p, *asJSON, p.Content)
	case "export":
		md, err := eng.ExportBank(*bank)
		if err != nil {
			fatal(err)
		}
		fmt.Print(md)
	case "stats":
		s, err := eng.Stats(*bank)
		if err != nil {
			fatal(err)
		}
		emit(s, *asJSON, fmt.Sprintf("bank=%s items=%d pages=%d weights=%+v", s.Bank, s.Items, s.Pages, s.Weights))
	default:
		usage()
		os.Exit(2)
	}
}

func emit(v any, asJSON bool, text string) {
	if asJSON {
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Println(text)
}

func splitCSV(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func usage() {
	fmt.Println(`artex-memory <command> [flags]

Commands: retain, recall, reflect, sleep, feedback, forget, compress, remember, page, export, stats
Flags: -root -bank -content -query -source -context -limit -page -name -id -question -useful -dry-run -json`)
}
