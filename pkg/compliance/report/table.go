package report

import (
	"context"
	"io"

	"golang.org/x/xerrors"

	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
)

type TableWriter struct {
	Report        string
	Output        io.Writer
	Severities    []dbTypes.Severity
	ColumnHeading []string
}

const (
	ControlIDColumn   = "ID"
	SeverityColumn    = "Severity"
	ControlNameColumn = "Control Name"
	StatusColumn      = "Status"
	IssuesColumn      = "Issues"
)

func (tw TableWriter) Write(_ context.Context, report *ComplianceReport) error {
	switch tw.Report {
	case allReport:
		if err := NewSummaryWriter(tw.Output).Write(report); err != nil {
			return err
		}
		return FindingsWriter{Output: tw.Output}.Write(report)
	case summaryReport:
		writer := NewSummaryWriter(tw.Output)
		return writer.Write(report)
	default:
		return xerrors.Errorf(`report %q not supported. Use "summary" or "all"`, tw.Report)
	}
}
