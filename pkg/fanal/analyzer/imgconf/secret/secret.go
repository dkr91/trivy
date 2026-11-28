package secret

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/image"
	"github.com/aquasecurity/trivy/pkg/fanal/secret"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
)

const analyzerVersion = 2

func init() {
	analyzer.RegisterConfigAnalyzer(analyzer.TypeImageConfigSecret, newSecretAnalyzer)
}

// secretAnalyzer detects secrets in container image config.
type secretAnalyzer struct {
	scanner secret.Scanner
}

func newSecretAnalyzer(opts analyzer.ConfigAnalyzerOptions) (analyzer.ConfigAnalyzer, error) {
	configPath := opts.SecretScannerOption.ConfigPath
	c, err := secret.ParseConfig(configPath)
	if err != nil {
		return nil, xerrors.Errorf("secret config error: %w", err)
	}
	scanner := secret.NewScanner(c)

	return &secretAnalyzer{
		scanner: scanner,
	}, nil
}

func (a *secretAnalyzer) Analyze(_ context.Context, input analyzer.ConfigAnalysisInput) (*analyzer.
	ConfigAnalysisResult, error) {
	if input.Config == nil {
		return nil, nil
	}
	b, err := json.MarshalIndent(input.Config, "  ", "")
	if err != nil {
		return nil, xerrors.Errorf("json marshal error: %w", err)
	}

	result := a.scanner.Scan(secret.ScanArgs{
		FilePath: "config.json",
		Content:  bytes.NewReader(b),
	})

	if len(result.Findings) == 0 {
		log.Debug("No secrets found in container image config")
		return nil, nil
	}

	lines := strings.Split(string(b), "\n")
	for i, f := range result.Findings {
		if f.StartLine < 1 || f.StartLine > len(lines) {
			continue
		}
		result.Findings[i].Layer = historyLayer(input.Config, lines[f.StartLine-1], f.Match)
	}

	return &analyzer.ConfigAnalysisResult{
		Secret: &result,
	}, nil
}

func (a *secretAnalyzer) Required(_ types.OS) bool {
	return true
}

func (a *secretAnalyzer) Type() analyzer.Type {
	return analyzer.TypeImageConfigSecret
}

func (a *secretAnalyzer) Version() int {
	return analyzerVersion
}

// historyLayer returns the layer of the history entry that put the given line of the
// marshaled config into the image. A secret is usually found twice: in the history
// entry itself ("created_by": "ENV KEY=value") and in the resulting config value
// ("KEY=value" in Env). Both are traced back to the same history entry.
//
// The instruction contains the secret itself, so CreatedBy is built from the masked
// match. If the masked value cannot be recovered, CreatedBy is left empty.
func historyLayer(cfg *v1.ConfigFile, line, maskedLine string) types.Layer {
	value := jsonLineValue(line)
	if value == "" {
		return types.Layer{}
	}

	idx := slices.IndexFunc(cfg.History, func(h v1.History) bool { return h.CreatedBy == value })
	if idx < 0 {
		// The last instruction wins, e.g. when an ENV is overwritten later.
		for i := len(cfg.History) - 1; i >= 0; i-- {
			if strings.Contains(cfg.History[i].CreatedBy, value) {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		return types.Layer{}
	}

	layer := image.HistoryLayers(cfg)[idx]
	layer.CreatedBy = ""
	if masked := jsonLineValue(maskedLine); masked != "" && masked != value {
		layer.CreatedBy = strings.ReplaceAll(cfg.History[idx].CreatedBy, value, masked)
	}
	return layer
}

// jsonLineValue extracts the string value from one line of indented JSON,
// such as `"created_by": "ENV A=b",` or `"A=b",`.
func jsonLineValue(line string) string {
	line = strings.TrimSuffix(strings.TrimSpace(line), ",")
	if i := strings.Index(line, `": `); i >= 0 {
		line = line[i+3:]
	}
	var value string
	if err := json.Unmarshal([]byte(line), &value); err != nil {
		return ""
	}
	return value
}
