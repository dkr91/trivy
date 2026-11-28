package image

import (
	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

// HistoryLayers returns the layer each history entry of the image config produced,
// indexed like cfg.History. CreatedBy is always set. DiffID is set only for entries
// that created a filesystem layer (RUN, COPY, ADD); instructions such as ENV or USER
// only change the config and therefore have no DiffID.
//
// If the number of non-empty history entries does not match the number of layers,
// the history cannot be trusted to line up with the layers and no DiffIDs are set.
func HistoryLayers(cfg *v1.ConfigFile) []types.Layer {
	if cfg == nil {
		return nil
	}

	var nonEmpty int
	for _, h := range cfg.History {
		if !h.EmptyLayer {
			nonEmpty++
		}
	}
	diffIDs := cfg.RootFS.DiffIDs
	assignDiffIDs := nonEmpty == len(diffIDs)

	layers := make([]types.Layer, len(cfg.History))
	var layerIndex int
	for i, h := range cfg.History {
		layers[i].CreatedBy = h.CreatedBy
		if h.EmptyLayer {
			continue
		}
		if assignDiffIDs {
			layers[i].DiffID = diffIDs[layerIndex].String()
		}
		layerIndex++
	}
	return layers
}
