package dockerfile

import (
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/misconf"
)

func Test_historyAnalyzer_AnalyzeLayers(t *testing.T) {
	cfg := &v1.ConfigFile{
		Config: v1.Config{User: "root"},
		History: []v1.History{
			{CreatedBy: "/bin/sh -c #(nop) ADD file:abc in / "},
			{CreatedBy: `/bin/sh -c #(nop)  CMD ["bash"]`, EmptyLayer: true},
			{CreatedBy: "RUN /bin/sh -c apt-get update # buildkit"},
			{CreatedBy: "ADD credentials /root/.aws/credentials # buildkit"},
			{CreatedBy: "USER root", EmptyLayer: true},
		},
		RootFS: v1.RootFS{DiffIDs: []v1.Hash{
			{Algorithm: "sha256", Hex: "base"},
			{Algorithm: "sha256", Hex: "update"},
			{Algorithm: "sha256", Hex: "add"},
		}},
	}

	a, err := newHistoryAnalyzer(analyzer.ConfigAnalyzerOptions{
		MisconfScannerOption: misconf.ScannerOption{
			DisableEmbeddedPolicies: false,
		},
	})
	require.NoError(t, err)

	got, err := a.Analyze(t.Context(), analyzer.ConfigAnalysisInput{Config: cfg})
	require.NoError(t, err)
	require.NotNil(t, got)

	layers := make(map[string]types.Layer)
	for _, f := range got.Misconfiguration.Failures {
		layers[f.ID] = f.Layer
	}

	// apt-get update alone, in its own RUN layer
	assert.Equal(t, types.Layer{
		DiffID:    "sha256:update",
		CreatedBy: "RUN /bin/sh -c apt-get update # buildkit",
	}, layers["DS-0017"])
	// ADD instead of COPY
	assert.Equal(t, types.Layer{
		DiffID:    "sha256:add",
		CreatedBy: "ADD credentials /root/.aws/credentials # buildkit",
	}, layers["DS-0005"])
	// root user, from the USER line that buildDockerfile appends for the config user
	assert.Equal(t, types.Layer{CreatedBy: "USER root"}, layers["DS-0002"])
	// missing HEALTHCHECK has no line and therefore no layer
	assert.Empty(t, layers["DS-0026"])
}
