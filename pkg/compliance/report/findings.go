package report

import (
	"fmt"
	"io"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/table"
	"github.com/aquasecurity/trivy/pkg/fanal/image"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/set"
	"github.com/aquasecurity/trivy/pkg/types"
)

const (
	CheckColumn     = "Check"
	TargetColumn    = "Package / Target"
	InstalledColumn = "Installed"
	FixedColumn     = "Fixed"
	LayerColumn     = "Layer (DiffID)"
	CreatedByColumn = "Created By"

	shortDiffIDLength  = 12
	maxCreatedByLength = 60
)

// Finding is one failed check of a control, flattened for the findings table.
type Finding struct {
	ControlID        string
	CheckID          string
	Severity         string
	Target           string
	PkgName          string
	InstalledVersion string
	FixedVersion     string
	Layer            ftypes.Layer
}

// BuildFindings lists every failed check of every control: vulnerabilities, failed
// misconfigurations and secrets, each with the image layer it was found in.
func BuildFindings(report *ComplianceReport) []Finding {
	var findings []Finding
	for _, control := range report.Results {
		for _, result := range control.Results {
			for _, v := range result.Vulnerabilities {
				findings = append(findings, Finding{
					ControlID:        control.ID,
					CheckID:          v.VulnerabilityID,
					Severity:         v.Severity,
					Target:           result.Target,
					PkgName:          v.PkgName,
					InstalledVersion: v.InstalledVersion,
					FixedVersion:     v.FixedVersion,
					Layer:            v.Layer,
				})
			}
			for _, m := range result.Misconfigurations {
				if m.Status != types.MisconfStatusFailure {
					continue
				}
				findings = append(findings, Finding{
					ControlID: control.ID,
					CheckID:   m.ID,
					Severity:  m.Severity,
					Target:    targetWithLine(result.Target, m.CauseMetadata.StartLine, m.Layer),
					Layer:     m.Layer,
				})
			}
			for _, s := range result.Secrets {
				findings = append(findings, Finding{
					ControlID: control.ID,
					CheckID:   s.RuleID,
					Severity:  s.Severity,
					Target:    targetWithLine(result.Target, s.StartLine, s.Layer),
					Layer:     s.Layer,
				})
			}
		}
	}
	return findings
}

// targetWithLine adds the line number for findings in real files. Findings traced to an
// image history entry are located by their layer, and their line number would only refer
// to the Dockerfile or config that Trivy reconstructs internally.
func targetWithLine(target string, line int, layer ftypes.Layer) string {
	if line <= 0 || layer.CreatedBy != "" {
		return target
	}
	return fmt.Sprintf("%s:%d", target, line)
}

// AddLayerHistory fills in the instruction that created each finding's layer, using the
// image history. Vulnerabilities only carry the layer hashes, not the instruction.
func AddLayerHistory(report *ComplianceReport, cfg v1.ConfigFile) {
	createdBy := make(map[string]string)
	for _, l := range image.HistoryLayers(&cfg) {
		if l.DiffID != "" {
			createdBy[l.DiffID] = l.CreatedBy
		}
	}
	if len(createdBy) == 0 {
		return
	}

	fill := func(l *ftypes.Layer) {
		if l.CreatedBy == "" && l.DiffID != "" {
			l.CreatedBy = createdBy[l.DiffID]
		}
	}
	for _, control := range report.Results {
		for _, result := range control.Results {
			for i := range result.Vulnerabilities {
				fill(&result.Vulnerabilities[i].Layer)
			}
			for i := range result.Misconfigurations {
				fill(&result.Misconfigurations[i].Layer)
			}
			for i := range result.Secrets {
				fill(&result.Secrets[i].Layer)
			}
		}
	}
}

// FindingsWriter writes the failed checks of each control as a table.
type FindingsWriter struct {
	Output io.Writer
}

func (w FindingsWriter) Write(report *ComplianceReport) error {
	findings := BuildFindings(report)
	if len(findings) == 0 {
		return nil
	}

	if _, err := fmt.Fprintf(w.Output, "\nFailed checks for compliance: %s\n", report.Title); err != nil {
		return xerrors.Errorf("failed to write findings report: %w", err)
	}

	t := table.New(w.Output)
	t.SetRowLines(false)
	t.SetHeaders(ControlIDColumn, CheckColumn, SeverityColumn, TargetColumn, InstalledColumn, FixedColumn,
		LayerColumn, CreatedByColumn)
	t.SetAutoMergeHeaders(true)

	seen := set.New[string]()
	var lastControlID string
	for _, f := range findings {
		target := f.Target
		if f.PkgName != "" {
			target = f.PkgName
		}
		row := []string{f.ControlID, f.CheckID, f.Severity, target, f.InstalledVersion, f.FixedVersion,
			shortDiffID(f.Layer.DiffID), shortCreatedBy(f.Layer.CreatedBy)}

		// The same secret is often found twice, in the history entry and in the
		// resulting config value. Both trace back to the same instruction.
		key := strings.Join(row, "\x00")
		if seen.Contains(key) {
			continue
		}
		seen.Append(key)

		// Show each control ID only on its first row.
		if f.ControlID == lastControlID {
			row[0] = ""
		}
		lastControlID = f.ControlID
		t.AddRow(row...)
	}
	t.Render()
	return nil
}

func shortDiffID(diffID string) string {
	if diffID == "" {
		return "-"
	}
	_, hash, found := strings.Cut(diffID, ":")
	if !found {
		hash = diffID
	}
	if len(hash) > shortDiffIDLength {
		hash = hash[:shortDiffIDLength]
	}
	return hash
}

// shortCreatedBy turns a history entry into the Dockerfile instruction it came from.
func shortCreatedBy(createdBy string) string {
	c := strings.TrimSpace(createdBy)
	if c == "" {
		return "-"
	}
	c = strings.TrimSpace(strings.TrimSuffix(c, "# buildkit"))
	switch {
	case strings.HasPrefix(c, "/bin/sh -c #(nop)"):
		c = strings.TrimSpace(strings.TrimPrefix(c, "/bin/sh -c #(nop)"))
	case strings.HasPrefix(c, "/bin/sh -c "):
		c = "RUN " + strings.TrimPrefix(c, "/bin/sh -c ")
	case strings.HasPrefix(c, "RUN /bin/sh -c "):
		c = "RUN " + strings.TrimPrefix(c, "RUN /bin/sh -c ")
	}
	c = strings.Join(strings.Fields(c), " ")
	if r := []rune(c); len(r) > maxCreatedByLength {
		c = string(r[:maxCreatedByLength-1]) + "…"
	}
	return c
}
