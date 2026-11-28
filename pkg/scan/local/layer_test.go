package local

import (
	"testing"

	"github.com/stretchr/testify/assert"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

func Test_mergeImageConfigLayerDigests(t *testing.T) {
	detail := ftypes.ArtifactDetail{
		Layers: ftypes.Layers{
			{Digest: "sha256:digest-run", DiffID: "sha256:diff-run"},
		},
		ImageConfig: ftypes.ImageConfigDetail{
			Misconfiguration: &ftypes.Misconfiguration{
				Failures: ftypes.MisconfResults{
					{Layer: ftypes.Layer{DiffID: "sha256:diff-run", CreatedBy: "RUN apt-get update"}},
					{Layer: ftypes.Layer{CreatedBy: "USER root"}},
				},
			},
			Secret: &ftypes.Secret{
				Findings: []ftypes.SecretFinding{
					{Layer: ftypes.Layer{DiffID: "sha256:diff-run"}},
				},
			},
		},
	}

	misconfs := mergeMisconfigurations("img", detail)
	assert.Equal(t, []ftypes.Layer{
		{Digest: "sha256:digest-run", DiffID: "sha256:diff-run", CreatedBy: "RUN apt-get update"},
		{CreatedBy: "USER root"},
	}, []ftypes.Layer{misconfs[0].Failures[0].Layer, misconfs[0].Failures[1].Layer})

	secrets := mergeSecrets("img", detail)
	assert.Equal(t, "sha256:digest-run", secrets[0].Findings[0].Layer.Digest)

	// The cached image config is left untouched.
	assert.Empty(t, detail.ImageConfig.Misconfiguration.Failures[0].Layer.Digest)
	assert.Empty(t, detail.ImageConfig.Secret.Findings[0].Layer.Digest)
	assert.Empty(t, detail.ImageConfig.Misconfiguration.FilePath)
}
