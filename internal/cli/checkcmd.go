package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/alexverify/eyebrow/internal/adapters/analyze"
	"github.com/alexverify/eyebrow/internal/adapters/discover"
	"github.com/alexverify/eyebrow/internal/adapters/hash"
	"github.com/alexverify/eyebrow/internal/adapters/policystore"
	"github.com/alexverify/eyebrow/internal/adapters/resolve"
	"github.com/alexverify/eyebrow/internal/app/ports"
	"github.com/alexverify/eyebrow/internal/app/scan"
	"github.com/alexverify/eyebrow/internal/domain/finding"
	"github.com/alexverify/eyebrow/internal/domain/policy"
)

// checkFinding is one finding in check's output: location and rule only. File
// content (snippet) and free text (explanation) stay out, because install-gate
// callers forward this output into user-visible messages.
type checkFinding struct {
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"`
	OWASP    string `json:"owasp,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Blocking bool   `json:"blocking"`
	// Muted marks a finding the --policy file suppresses. It stays listed so
	// the suppression is visible, and it never blocks.
	Muted bool `json:"muted,omitempty"`
}

type checkReport struct {
	Verdict     string         `json:"verdict"` // "pass" | "block"
	FailOn      string         `json:"failOn"`
	Type        string         `json:"type"`
	Name        string         `json:"name"`
	ContentHash string         `json:"contentHash,omitempty"`
	Findings    []checkFinding `json:"findings"`
	// UnscannedOmitted counts CHECK-UNSCANNED-FILE findings left out of
	// Findings past maxUnscannedListed. The verdict still counts them.
	UnscannedOmitted int `json:"unscannedOmitted,omitempty"`
}

// maxUnscannedListed caps the CHECK-UNSCANNED-FILE findings a report lists. A
// package with images, native addons or a git history has hundreds of files
// no rule can read; listing each buries the findings that matter.
const maxUnscannedListed = 20

// runCheck scans one folder as an untrusted skill or plugin: the install gate
// for a package staged before it lands. Local resolution is confined to the
// folder and the resolver is offline; Build is used, never Run, so nothing is
// written. Exit 1 when any finding reaches --fail-on. --policy applies the
// team's ignoreRules and mutes, the same ones verify applies.
func (a *App) runCheck(ctx context.Context, args []string) int {
	fs := a.flagSet("check")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	failOn := fs.String("fail-on", "high", "lowest severity that fails the check (critical|high|medium|low)")
	policyPath := fs.String("policy", "", "policy file whose ignoreRules and mutes apply (default: none)")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if fs.NArg() == 0 {
		_, _ = fmt.Fprintln(a.Stderr, "check: missing folder (usage: eyebrow check <dir> [--json] [--fail-on high] [--policy file])")
		return ExitUsage
	}
	dir := fs.Arg(0)
	// flag stops at the first positional; parse what follows the folder too.
	if err := fs.Parse(fs.Args()[1:]); err != nil {
		return ExitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(a.Stderr, "check: unexpected argument %q\n", fs.Arg(0))
		return ExitUsage
	}
	if !knownSeverity(finding.Severity(*failOn)) {
		_, _ = fmt.Fprintf(a.Stderr, "check: unknown --fail-on %q (want critical, high, medium or low)\n", *failOn)
		return ExitUsage
	}
	root, err := checkFolder(dir)
	if err != nil {
		_, _ = fmt.Fprintf(a.Stderr, "check: %v\n", err)
		return ExitUsage
	}
	pol, err := checkPolicy(*policyPath, root)
	if err != nil {
		_, _ = fmt.Fprintf(a.Stderr, "check: %v\n", err)
		return ExitUsage
	}
	// An explicit --fail-on wins; without it the policy sets the threshold,
	// as failOnSeverity does for verify --ci. No policy keeps the default.
	threshold := finding.Severity(*failOn)
	if *policyPath != "" && !flagGiven(fs, "fail-on") {
		threshold = pol.FailOnSeverity
	}

	svc := scan.New(scan.Deps{
		Discoverer: discover.NewDir(root),
		Resolver:   resolve.NewOfflineRouterWith(resolve.RouterOptions{ConfineRoot: root}),
		Hasher:     hash.New(),
		Analyzer:   analyze.NewChain(analyze.NewStrictNative()),
		Clock:      a.Clock,
	})
	lf, err := svc.Build(ctx, []ports.Scope{{Kind: "project", Path: root}})
	if err != nil {
		return a.fail("check", err)
	}
	if len(lf.Artifacts) != 1 {
		return a.fail("check", fmt.Errorf("expected one artifact, got %d", len(lf.Artifacts)))
	}
	e := lf.Artifacts[0]
	rep := checkReport{
		Verdict:     "pass",
		FailOn:      string(threshold),
		Type:        string(e.Type),
		Name:        e.Name,
		ContentHash: e.ContentHash,
		Findings:    []checkFinding{},
	}
	// The folder reader and the analyzer can both report the same entry (a
	// symlinked SKILL.md); list each rule, file and line once.
	seen := map[checkFinding]bool{}
	unscanned := 0
	for _, f := range e.Findings {
		muted := pol.Ignores(f.RuleID)
		blocking := !muted && f.Severity.AtLeast(threshold)
		if blocking {
			rep.Verdict = "block"
		}
		cf := checkFinding{
			RuleID: f.RuleID, Severity: string(f.Severity), OWASP: f.OWASP,
			File: f.File, Line: f.Line, Blocking: blocking, Muted: muted,
		}
		if seen[cf] {
			continue
		}
		seen[cf] = true
		if f.RuleID == finding.RuleUnscannedFile {
			if unscanned++; unscanned > maxUnscannedListed {
				rep.UnscannedOmitted++
				continue
			}
		}
		rep.Findings = append(rep.Findings, cf)
	}

	if *jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return a.fail("check", err)
		}
	} else {
		writeCheckText(a.Stdout, rep)
	}
	if rep.Verdict == "block" {
		return ExitDrift
	}
	return ExitOK
}

// checkPolicy loads the --policy file. No flag means no policy. A file the
// caller named must exist: a typo must not silently drop every mute. A file
// inside root (the untrusted folder, symlinks resolved) is refused, so a
// package cannot ship the policy that mutes its own findings.
func checkPolicy(path, root string) (policy.Policy, error) {
	if path == "" {
		return policy.Default(), nil
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		abs, err := filepath.Abs(resolved)
		if err != nil {
			return policy.Policy{}, fmt.Errorf("policy %q: %w", path, err)
		}
		if rel, err := filepath.Rel(root, abs); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return policy.Policy{}, fmt.Errorf("policy %q is inside the checked folder; keep it outside the package", path)
		}
	}
	p, present, err := policystore.Load(path)
	if err != nil {
		return policy.Policy{}, fmt.Errorf("policy: %w", err)
	}
	if !present {
		return policy.Policy{}, fmt.Errorf("policy %q: file not found", path)
	}
	if !knownSeverity(p.FailOnSeverity) {
		return policy.Policy{}, fmt.Errorf("policy %q: unknown failOnSeverity %q (want critical, high, medium or low)", path, p.FailOnSeverity)
	}
	return p, nil
}

// flagGiven reports whether the command line set the named flag, as opposed
// to the flag keeping its default.
func flagGiven(fs *flag.FlagSet, name string) bool {
	given := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			given = true
		}
	})
	return given
}

func knownSeverity(s finding.Severity) bool {
	switch s {
	case finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow:
		return true
	}
	return false
}

// checkFolder returns dir as an absolute path with every symlink resolved, the
// form the confined resolver requires. A folder reached through a symlink
// (macOS $TMPDIR) must not read as outside itself.
func checkFolder(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("folder %q: %w", dir, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("folder %q: %w", dir, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("folder %q: %w", dir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%q is not a folder", dir)
	}
	return resolved, nil
}

func writeCheckText(w io.Writer, r checkReport) {
	blocking := 0
	for _, f := range r.Findings {
		if f.Blocking {
			blocking++
		}
	}
	_, _ = fmt.Fprintf(w, "check: %s (%s): %s, %d finding(s), %d at or above %s\n",
		safeText(r.Name), r.Type, r.Verdict, len(r.Findings), blocking, r.FailOn)
	for _, f := range r.Findings {
		loc := safeText(f.File)
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		muted := ""
		if f.Muted {
			muted = " (muted)"
		}
		_, _ = fmt.Fprintf(w, "  [%s] %s %s%s\n", f.Severity, f.RuleID, loc, muted)
	}
	if r.UnscannedOmitted > 0 {
		_, _ = fmt.Fprintf(w, "  … %d more CHECK-UNSCANNED-FILE not listed\n", r.UnscannedOmitted)
	}
}

// safeText quotes a name the package supplied (its own name, a file name)
// when it carries a control character, so a hostile package cannot forge
// output lines or send terminal escapes.
func safeText(s string) string {
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return fmt.Sprintf("%q", s)
	}
	return s
}
