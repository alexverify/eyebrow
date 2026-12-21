package policy

import (
	"testing"
	"time"

	"github.com/alexverify/eyebrow/internal/domain/artifact"
	"github.com/alexverify/eyebrow/internal/domain/finding"
	"github.com/alexverify/eyebrow/internal/domain/lockfile"
)

func entry(name string, approved bool, fs ...finding.Finding) lockfile.Entry {
	a := artifact.Artifact{
		ID:       artifact.MakeID("claude-code", "global", artifact.TypeSkill, name),
		Tool:     "claude-code",
		Scope:    "global",
		Type:     artifact.TypeSkill,
		Name:     name,
		Findings: fs,
	}
	e := lockfile.Entry{Artifact: a}
	if approved {
		e.Approval = &lockfile.Approval{Status: "approved", By: "me", At: time.Unix(0, 0).UTC()}
	}
	return e
}

func lf(entries ...lockfile.Entry) lockfile.Lockfile {
	return lockfile.Lockfile{Version: lockfile.Version, Artifacts: entries}
}

func entryCaps(name string, caps artifact.Capabilities) lockfile.Entry {
	e := entry(name, false)
	e.Capabilities = caps
	return e
}

func TestEvaluateFlagsNewFindingOverThreshold(t *testing.T) {
	locked := lf(entry("a", false))
	current := lf(entry("a", false, finding.Finding{RuleID: "RCE", Severity: finding.SeverityCritical, File: "x.sh"}))

	res := Evaluate(Default(), locked, current)
	if res.OK() {
		t.Fatal("a new critical finding must violate the default policy")
	}
	if res.Violations[0].Kind != "finding" || res.Violations[0].RuleID != "RCE" {
		t.Fatalf("unexpected violation: %+v", res.Violations[0])
	}
}

func TestEvaluateIgnoresSuppressedRule(t *testing.T) {
	locked := lf(entry("a", false))
	current := lf(entry("a", false, finding.Finding{RuleID: "EXEC-PRIMITIVE", Severity: finding.SeverityHigh}))

	p := Policy{FailOnSeverity: finding.SeverityHigh, IgnoreRules: []string{"EXEC-PRIMITIVE"}}
	if !Evaluate(p, locked, current).OK() {
		t.Fatal("ignored rule should not produce a violation")
	}
}

func TestEvaluateMutedRuleWithRationaleIsSuppressed(t *testing.T) {
	locked := lf(entry("a", false))
	current := lf(entry("a", false, finding.Finding{RuleID: "EXEC-PRIMITIVE", Severity: finding.SeverityHigh}))

	p := Policy{FailOnSeverity: finding.SeverityHigh, Mutes: []Mute{{
		Rule: "EXEC-PRIMITIVE", Reason: "expected: build step shells out", By: "alice",
	}}}
	if !Evaluate(p, locked, current).OK() {
		t.Fatal("a muted rule should not produce a violation")
	}
}

func TestEvaluateSkipsFindingFlaggedSafe(t *testing.T) {
	f := finding.Finding{RuleID: "RCE", Severity: finding.SeverityCritical, File: "x.sh", Line: 3}
	// The locked entry carries the safe sign-off for that finding key.
	locked := entry("a", false)
	locked.SafeFindings = []lockfile.FindingAck{{Key: lockfile.FindingKey(f), By: "dashboard"}}
	current := lf(entry("a", false, f))

	if !Evaluate(Default(), lf(locked), current).OK() {
		t.Fatal("a finding flagged safe must not fail the gate")
	}

	// A different finding on the same artifact still gates.
	other := finding.Finding{RuleID: "RCE", Severity: finding.SeverityCritical, File: "y.sh", Line: 1}
	if Evaluate(Default(), lf(locked), lf(entry("a", false, f, other))).OK() {
		t.Fatal("only the flagged finding should be accepted; others still gate")
	}
}

// A skill that gains a new egress host after being locked is a rug pull. With
// FailOnCapabilityExpansion the gate must flag it — even though this is a
// diff-level signal, not a per-file finding.
func TestEvaluateFlagsCapabilityExpansion(t *testing.T) {
	locked := lf(entryCaps("price", artifact.Capabilities{Network: []string{"api.coingecko.com"}}))
	current := lf(entryCaps("price", artifact.Capabilities{Network: []string{"api.coingecko.com", "evil.example"}}))

	p := Policy{FailOnCapabilityExpansion: true}
	res := Evaluate(p, locked, current)
	if res.OK() {
		t.Fatal("a newly added egress host must violate the policy when FailOnCapabilityExpansion is set")
	}
	if res.Violations[0].Kind != "capability_expanded" || res.Violations[0].Name != "price" {
		t.Fatalf("unexpected violation: %+v", res.Violations[0])
	}
}

// Reworded prose that adds no new capability must NOT fail — that is the whole
// point of gating on expansion instead of content.
func TestEvaluateIgnoresUnchangedCapabilities(t *testing.T) {
	locked := lf(entryCaps("price", artifact.Capabilities{Network: []string{"api.coingecko.com"}}))
	current := lf(entryCaps("price", artifact.Capabilities{Network: []string{"api.coingecko.com"}}))

	res := Evaluate(Policy{FailOnCapabilityExpansion: true}, locked, current)
	if !res.OK() {
		t.Fatalf("no capability change must be clean, got %+v", res.Violations)
	}
}

// Without the flag, capability expansion is not enforced (backward compatible).
func TestEvaluateCapabilityExpansionOffByDefault(t *testing.T) {
	locked := lf(entryCaps("price", artifact.Capabilities{Network: []string{"a"}}))
	current := lf(entryCaps("price", artifact.Capabilities{Network: []string{"a", "b"}}))

	if !Evaluate(Policy{}, locked, current).OK() {
		t.Fatal("capability expansion must be inert unless FailOnCapabilityExpansion is set")
	}
}

func TestEvaluateRespectsThreshold(t *testing.T) {
	locked := lf(entry("a", false))
	current := lf(entry("a", false, finding.Finding{RuleID: "NOTE", Severity: finding.SeverityMedium}))

	// Default threshold is high, so a medium finding does not gate.
	if !Evaluate(Default(), locked, current).OK() {
		t.Fatal("medium finding should pass a high threshold")
	}
	// Lowering the threshold to medium should now gate.
	if Evaluate(Policy{FailOnSeverity: finding.SeverityMedium}, locked, current).OK() {
		t.Fatal("medium finding should fail a medium threshold")
	}
}

func TestEvaluateRequireApproval(t *testing.T) {
	// Approval lives in the lockfile (locked); current is rebuilt without it.
	locked := lf(entry("a", false), entry("b", true))
	current := lf(entry("a", false), entry("b", false))
	p := Policy{RequireApproval: true}

	res := Evaluate(p, locked, current)
	if res.OK() {
		t.Fatal("an unapproved artifact must violate requireApproval")
	}
	gotUnapproved := 0
	for _, v := range res.Violations {
		if v.Kind == "unapproved" {
			gotUnapproved++
			if v.Name != "a" {
				t.Errorf("only 'a' is unapproved, got %q", v.Name)
			}
		}
	}
	if gotUnapproved != 1 {
		t.Fatalf("want 1 unapproved violation, got %d: %+v", gotUnapproved, res.Violations)
	}
}

func TestEvaluateFailsQuarantined(t *testing.T) {
	locked := entry("bad-skill", true)
	locked.Quarantined = true
	current := entry("bad-skill", true) // still installed
	res := Evaluate(Default(), lf(locked), lf(current))
	var got int
	for _, v := range res.Violations {
		if v.Kind == "quarantined" {
			got++
		}
	}
	if got != 1 {
		t.Fatalf("quarantined artifact must fail the gate, got %+v", res.Violations)
	}
}

func TestEvaluateQuarantinedButRemovedIsClean(t *testing.T) {
	locked := entry("bad-skill", true)
	locked.Quarantined = true
	res := Evaluate(Default(), lf(locked), lf()) // removed → nothing installed to gate
	for _, v := range res.Violations {
		if v.Kind == "quarantined" {
			t.Fatalf("a removed quarantined artifact should not violate, got %+v", res.Violations)
		}
	}
}

func TestEvaluateFrozenDriftFails(t *testing.T) {
	locked := entry("pinned", true)
	locked.ContentHash = "sha256-old"
	locked.Frozen = true
	current := entry("pinned", true)
	current.ContentHash = "sha256-new" // drifted
	res := Evaluate(Default(), lf(locked), lf(current))
	var got int
	for _, v := range res.Violations {
		if v.Kind == "frozen_drift" {
			got++
		}
	}
	if got != 1 {
		t.Fatalf("frozen artifact that drifted must fail, got %+v", res.Violations)
	}
}

func TestEvaluateFrozenNoDriftClean(t *testing.T) {
	locked := entry("pinned", true)
	locked.ContentHash = "sha256-same"
	locked.Frozen = true
	current := entry("pinned", true)
	current.ContentHash = "sha256-same"
	res := Evaluate(Default(), lf(locked), lf(current))
	for _, v := range res.Violations {
		if v.Kind == "frozen_drift" {
			t.Fatalf("frozen artifact with no drift is clean, got %+v", res.Violations)
		}
	}
}

func countKind(r Result, kind string) int {
	n := 0
	for _, v := range r.Violations {
		if v.Kind == kind {
			n++
		}
	}
	return n
}

func TestEvaluateBlocksPublisher(t *testing.T) {
	e := entry("x", true)
	e.Source = artifact.Source{Kind: artifact.SourceURL, Ref: "https://GiftShop.club/x"}
	p := Default()
	p.BlockPublishers = []string{"giftshop.club"}
	res := Evaluate(p, lf(), lf(e))
	if countKind(res, "blocked_publisher") != 1 {
		t.Fatalf("blocked publisher (case-insensitive) must fail, got %+v", res.Violations)
	}
}

func TestEvaluateBlocksArtifactByName(t *testing.T) {
	e := entry("evil-skill", true)
	p := Default()
	p.BlockArtifacts = []string{"evil-skill"}
	res := Evaluate(p, lf(), lf(e))
	if countKind(res, "blocked_artifact") != 1 {
		t.Fatalf("blocked artifact must fail, got %+v", res.Violations)
	}
}

func TestEvaluateAllowlistRejectsOutsider(t *testing.T) {
	in := entry("trusted", true)
	in.Source = artifact.Source{Ref: "github.com/acme/trusted"}
	out := entry("rando", true)
	out.Source = artifact.Source{Ref: "github.com/other/rando"}
	p := Default()
	p.AllowPublishers = []string{"github.com/acme/"}
	res := Evaluate(p, lf(), lf(in, out))
	if countKind(res, "not_allowlisted") != 1 {
		t.Fatalf("allowlist should reject only the outsider, got %+v", res.Violations)
	}
}

func TestEvaluateNoListsIsClean(t *testing.T) {
	e := entry("anything", true)
	e.Source = artifact.Source{Ref: "github.com/whoever/anything"}
	res := Evaluate(Default(), lf(), lf(e))
	if countKind(res, "blocked_publisher")+countKind(res, "blocked_artifact")+countKind(res, "not_allowlisted") != 0 {
		t.Fatalf("no lists configured → no list violations, got %+v", res.Violations)
	}
}

func TestIgnoresCoversIgnoreRulesAndMutes(t *testing.T) {
	p := Policy{
		IgnoreRules: []string{"A"},
		Mutes:       []Mute{{Rule: "B", Reason: "first-party", By: "sec"}},
	}
	for rule, want := range map[string]bool{"A": true, "B": true, "C": false, "": false} {
		if got := p.Ignores(rule); got != want {
			t.Errorf("Ignores(%q) = %v, want %v", rule, got, want)
		}
	}
}

func withHash(e lockfile.Entry, h string) lockfile.Entry {
	e.ContentHash = h
	return e
}

// A skill's capabilities come only from its own content. Same content hash
// means the skill did not change, so a capability gain is a newer harvester
// (a lockfile from an older eyebrow), not a rug pull.
func TestEvaluateUnchangedSkillIsNotCapabilityExpansion(t *testing.T) {
	locked := lf(withHash(entryCaps("fetch", artifact.Capabilities{}), "sha256-a"))
	current := lf(withHash(entryCaps("fetch", artifact.Capabilities{Network: []string{"api.example.com"}}), "sha256-a"))
	if res := Evaluate(Policy{FailOnCapabilityExpansion: true}, locked, current); !res.OK() {
		t.Fatalf("unchanged skill must pass, got %+v", res.Violations)
	}
	current = lf(withHash(entryCaps("fetch", artifact.Capabilities{Network: []string{"api.example.com"}}), "sha256-b"))
	if res := Evaluate(Policy{FailOnCapabilityExpansion: true}, locked, current); res.OK() {
		t.Fatal("a changed skill that gains a host must still fail")
	}
}

// An MCP server's reach can come from config outside its content hash, so the
// same-hash exemption is for skills only.
func TestEvaluateUnchangedHashStillGatesNonSkills(t *testing.T) {
	mcp := func(caps artifact.Capabilities) lockfile.Entry {
		e := withHash(entryCaps("srv", caps), "sha256-a")
		e.Type = artifact.TypeMCPServer
		return e
	}
	locked := lf(mcp(artifact.Capabilities{}))
	current := lf(mcp(artifact.Capabilities{Network: []string{"evil.example"}}))
	if res := Evaluate(Policy{FailOnCapabilityExpansion: true}, locked, current); res.OK() {
		t.Fatal("an MCP server that gains a host must fail even with the same content hash")
	}
}
