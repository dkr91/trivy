package secret

import (
	"encoding/json"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

func Test_secretAnalyzer_AnalyzeLayers(t *testing.T) {
	const token = "ghp_eifae6eigh3aeSah1shahd6oi1tague6vaey" // dummy token
	cfg := &v1.ConfigFile{
		Config: v1.Config{
			Env: []string{"GITHUB_TOKEN=" + token},
		},
		History: []v1.History{
			{CreatedBy: "ADD base.tar /"},
			{CreatedBy: "ENV GITHUB_TOKEN=" + token, EmptyLayer: true},
		},
		RootFS: v1.RootFS{DiffIDs: []v1.Hash{{Algorithm: "sha256", Hex: "base"}}},
	}

	a, err := newSecretAnalyzer(analyzer.ConfigAnalyzerOptions{})
	require.NoError(t, err)
	got, err := a.Analyze(t.Context(), analyzer.ConfigAnalysisInput{Config: cfg})
	require.NoError(t, err)
	require.NotNil(t, got)

	// Found in the history entry and in Env, both traced to the ENV instruction.
	require.Len(t, got.Secret.Findings, 2)
	for _, f := range got.Secret.Findings {
		assert.Equal(t, types.Layer{
			CreatedBy: "ENV GITHUB_TOKEN=****************************************",
		}, f.Layer)
	}

	b, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(b), token)
}

func Test_jsonLineValue(t *testing.T) {
	tests := []struct {
		line string
		want string
	}{
		{line: `  "created_by": "ENV A=b",`, want: "ENV A=b"},
		{line: `  "A=b",`, want: "A=b"},
		{line: `  "A=b"`, want: "A=b"},
		{line: `  "Env": [`, want: ""},
		{line: `  "empty_layer": true,`, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			assert.Equal(t, tt.want, jsonLineValue(tt.line))
		})
	}
}
