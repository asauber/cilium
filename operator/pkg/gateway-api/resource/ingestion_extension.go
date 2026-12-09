package resource

import (
	"context"
	"fmt"

	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"
)

type IngestionExtension interface {
	GetIngestionExtension() IngestionExtensionFunc
}

type IngestionExtensionFunc func(
	ctx context.Context,
	inputs ingestion.Input,
	attachedModel *model.Model,
) (*model.Model, error)

func (gr *GatewayRegistry) ApplyIngestionExtensions(
	ctx context.Context, inputs ingestion.Input, m *model.Model,
) (*model.Model, error) {
	for _, entry := range gr.resources {
		extension := entry.GetIngestionExtension()
		if extension == nil {
			continue
		}
		updated, err := extension(ctx, inputs, m)
		if err != nil {
			return nil, fmt.Errorf("ingestion extension for %T failed: %w", entry.GetResource(), err)
		}
		if updated == nil {
			return nil, fmt.Errorf("ingestion extension for %T returned a nil model", entry.GetResource())
		}
		m = updated
	}
	return m, nil
}
