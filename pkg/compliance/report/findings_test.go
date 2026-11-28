package report_test

import (
	"bytes"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy/pkg/compliance/report"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

const (
	baseDiffID = "sha256:8d796fa548097cef349c3c59fd49c2e9a603eabca13d312e9d19c26b6420dab1"
	runDiffID  = "sha256:b9b7f9a7f5f784c7156a99584ac396ced0422b39ac796b748dcdab3d163cfd72"
)

func findingsTestReport() *report.ComplianceReport {
	secret := types.DetectedSecret{
		RuleID:   "aws-access-key-id",
		Severity: "CRITICAL",
		Layer:    ftypes.Layer{CreatedBy: "ENV AWS_ACCESS_KEY_ID=****"},
	}
	return &report.ComplianceReport{
		Title: "CIS",
		Results: []*report.ControlCheckResult{
			{
				ID: "4.4",
				Results: types.Results{
					{
						Target: "img (debian 9.13)",
						Vulnerabilities: []types.DetectedVulnerability{
							{
								VulnerabilityID:  "CVE-2019-12900",
								PkgName:          "bzip2",
								InstalledVersion: "1.0.6-8.1",
								FixedVersion:     "1.0.6-8.1+deb9u1",
								Layer:            ftypes.Layer{DiffID: baseDiffID},
								Vulnerability:    dbTypes.Vulnerability{Severity: "CRITICAL"},
							},
						},
					},
				},
			},
			{
				ID: "4.7",
				Results: types.Results{
					{
						Target: "img",
						Misconfigurations: []types.DetectedMisconfiguration{
							{
								ID:            "DS-0017",
								Severity:      "HIGH",
								Status:        types.MisconfStatusFailure,
								CauseMetadata: ftypes.CauseMetadata{StartLine: 2},
								Layer:         ftypes.Layer{DiffID: runDiffID, CreatedBy: "RUN /bin/sh -c apt-get update # buildkit"},
							},
							{
								ID:     "DS-0099",
								Status: types.MisconfStatusPassed,
							},
						},
					},
				},
			},
			{
				ID: "4.10",
				Results: types.Results{
					// The same secret, once from the history entry and once from Env.
					{Target: "img", Secrets: []types.DetectedSecret{secret, secret}},
				},
			},
		},
	}
}

func TestBuildFindings(t *testing.T) {
	got := report.BuildFindings(findingsTestReport())
	require.Len(t, got, 4, "passed misconfigurations are not findings")

	assert.Equal(t, report.Finding{
		ControlID:        "4.4",
		CheckID:          "CVE-2019-12900",
		Severity:         "CRITICAL",
		Target:           "img (debian 9.13)",
		PkgName:          "bzip2",
		InstalledVersion: "1.0.6-8.1",
		FixedVersion:     "1.0.6-8.1+deb9u1",
		Layer:            ftypes.Layer{DiffID: baseDiffID},
	}, got[0])
	// Traced to a history entry, so no line of the reconstructed Dockerfile.
	assert.Equal(t, "img", got[1].Target)
}

func TestAddLayerHistory(t *testing.T) {
	r := findingsTestReport()
	report.AddLayerHistory(r, v1.ConfigFile{
		History: []v1.History{
			{CreatedBy: "/bin/sh -c #(nop) ADD file:abc in / "},
			{CreatedBy: "RUN /bin/sh -c apt-get update # buildkit"},
		},
		RootFS: v1.RootFS{DiffIDs: []v1.Hash{mustHash(t, baseDiffID), mustHash(t, runDiffID)}},
	})

	assert.Equal(t, "/bin/sh -c #(nop) ADD file:abc in / ",
		r.Results[0].Results[0].Vulnerabilities[0].Layer.CreatedBy)
}

func TestFindingsWriter_Write(t *testing.T) {
	buf := new(bytes.Buffer)
	require.NoError(t, report.FindingsWriter{Output: buf}.Write(findingsTestReport()))

	want := `
Failed checks for compliance: CIS
┌──────┬───────────────────┬──────────┬──────────────────┬───────────┬──────────────────┬────────────────┬────────────────────────────┐
│  ID  │       Check       │ Severity │ Package / Target │ Installed │      Fixed       │ Layer (DiffID) │         Created By         │
├──────┼───────────────────┼──────────┼──────────────────┼───────────┼──────────────────┼────────────────┼────────────────────────────┤
│ 4.4  │ CVE-2019-12900    │ CRITICAL │ bzip2            │ 1.0.6-8.1 │ 1.0.6-8.1+deb9u1 │ 8d796fa54809   │ -                          │
│ 4.7  │ DS-0017           │ HIGH     │ img              │           │                  │ b9b7f9a7f5f7   │ RUN apt-get update         │
│ 4.10 │ aws-access-key-id │ CRITICAL │ img              │           │                  │ -              │ ENV AWS_ACCESS_KEY_ID=**** │
└──────┴───────────────────┴──────────┴──────────────────┴───────────┴──────────────────┴────────────────┴────────────────────────────┘
`
	assert.Equal(t, want, buf.String())
}

func TestFindingsWriter_WriteNoFindings(t *testing.T) {
	buf := new(bytes.Buffer)
	require.NoError(t, report.FindingsWriter{Output: buf}.Write(&report.ComplianceReport{}))
	assert.Empty(t, buf.String())
}

func mustHash(t *testing.T, s string) v1.Hash {
	h, err := v1.NewHash(s)
	require.NoError(t, err)
	return h
}
