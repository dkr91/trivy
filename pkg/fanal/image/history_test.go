package image

import (
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/stretchr/testify/assert"

	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

func TestHistoryLayers(t *testing.T) {
	diffA := v1.Hash{Algorithm: "sha256", Hex: "aaaa"}
	diffB := v1.Hash{Algorithm: "sha256", Hex: "bbbb"}
	history := []v1.History{
		{CreatedBy: "ADD base.tar /"},
		{CreatedBy: "ENV A=b", EmptyLayer: true},
		{CreatedBy: "RUN apt-get update"},
		{CreatedBy: "USER root", EmptyLayer: true},
	}

	tests := []struct {
		name string
		cfg  *v1.ConfigFile
		want []types.Layer
	}{
		{
			name: "non-empty history entries get the layers in order",
			cfg: &v1.ConfigFile{
				History: history,
				RootFS:  v1.RootFS{DiffIDs: []v1.Hash{diffA, diffB}},
			},
			want: []types.Layer{
				{CreatedBy: "ADD base.tar /", DiffID: "sha256:aaaa"},
				{CreatedBy: "ENV A=b"},
				{CreatedBy: "RUN apt-get update", DiffID: "sha256:bbbb"},
				{CreatedBy: "USER root"},
			},
		},
		{
			name: "history does not line up with the layers",
			cfg: &v1.ConfigFile{
				History: history,
				RootFS:  v1.RootFS{DiffIDs: []v1.Hash{diffA}},
			},
			want: []types.Layer{
				{CreatedBy: "ADD base.tar /"},
				{CreatedBy: "ENV A=b"},
				{CreatedBy: "RUN apt-get update"},
				{CreatedBy: "USER root"},
			},
		},
		{
			name: "nil config",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, HistoryLayers(tt.cfg))
		})
	}
}
