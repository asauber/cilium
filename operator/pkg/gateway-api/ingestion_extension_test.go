// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/resource"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"
)

type resourceWithIngestionExtension struct {
	resource.Resource
	extension resource.IngestionExtensionFunc
}

func (r resourceWithIngestionExtension) GetIngestionExtension() resource.IngestionExtensionFunc {
	return r.extension
}

// TestApplyIngestionExtensionsInRegistryOrder verifies that the reconciler skips
// resources with nil callbacks and invokes the HTTPRoute callback before the
// BackendTLSPolicy callback. The first callback receives the original context,
// ingestion inputs and model. Its replacement model becomes the
// second callback's input, and the second callback supplies the final result.
func TestApplyIngestionExtensionsInRegistryOrder(t *testing.T) {
	ctx := t.Context()
	inputs := ingestion.Input{
		AdditionalResources: map[schema.GroupKind]any{
			{Group: gatewayv1.GroupVersion.Group, Kind: "HTTPRoute"}: "test input",
		},
	}
	initial := &model.Model{}
	replacement := &model.Model{HTTP: []model.HTTPListener{{Name: "replacement"}}}
	final := &model.Model{HTTP: []model.HTTPListener{{Name: "final"}}}
	registry := resource.NewGatewayRegistry(helpers.ResourceConfig{})
	entries := registry.GetResources()
	for i, entry := range entries {
		var extension resource.IngestionExtensionFunc
		switch entry.GetResource().(type) {
		case *gatewayv1.HTTPRoute:
			extension = func(
				gotCtx context.Context,
				gotInputs ingestion.Input,
				m *model.Model,
			) (*model.Model, error) {
				require.Equal(t, ctx, gotCtx)
				require.Equal(t, inputs, gotInputs)
				require.Same(t, initial, m)
				return replacement, nil
			}
		case *gatewayv1.BackendTLSPolicy:
			extension = func(
				_ context.Context, gotInputs ingestion.Input, m *model.Model,
			) (*model.Model, error) {
				require.Equal(t, inputs, gotInputs)
				require.Same(t, replacement, m)
				return final, nil
			}
		default:
			continue
		}
		entries[i] = resourceWithIngestionExtension{Resource: entry, extension: extension}
	}
	result, err := registry.ApplyIngestionExtensions(ctx, inputs, initial)
	require.NoError(t, err)
	require.Same(t, final, result)
}

// TestApplyIngestionExtensionsErrors verifies that a registry without callbacks
// returns the original model. If a callback fails or returns a nil model, the
// reconciler identifies the resource in the error and stops before the next
// callback. It wraps callback errors so callers can still match the cause.
func TestApplyIngestionExtensionsErrors(t *testing.T) {
	initial := &model.Model{}
	config := helpers.ResourceConfig{}
	registry := resource.NewGatewayRegistry(config)
	result, err := registry.ApplyIngestionExtensions(t.Context(), ingestion.Input{}, initial)
	require.NoError(t, err)
	require.Same(t, initial, result)

	extensionError := errors.New("extension failed")
	for _, tt := range []struct {
		err     error
		message string
	}{
		{extensionError, "ingestion extension for *v1.HTTPRoute failed"},
		{nil, "ingestion extension for *v1.HTTPRoute returned a nil model"},
	} {
		t.Run(tt.message, func(t *testing.T) {
			registry := &resource.GatewayRegistry{}
			registry.AddResource(resourceWithIngestionExtension{
				Resource: resource.NewHTTPRouteResource(config),
				extension: func(context.Context, ingestion.Input, *model.Model) (*model.Model, error) {
					return nil, tt.err
				},
			})
			registry.AddResource(resourceWithIngestionExtension{
				Resource: resource.NewTLSRouteResource(config),
				extension: func(context.Context, ingestion.Input, *model.Model) (*model.Model, error) {
					t.Fatal("ingestion continued after an extension failure")
					return nil, nil
				},
			})
			result, err := registry.ApplyIngestionExtensions(t.Context(), ingestion.Input{}, initial)
			require.Nil(t, result)
			require.ErrorContains(t, err, tt.message)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			}
		})
	}
}
