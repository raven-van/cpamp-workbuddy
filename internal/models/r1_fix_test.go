package models

import (
	"testing"
)

func TestParseV3ConfigSkipsDisabledModelsInProductFeaturesMerge(t *testing.T) {
	body := []byte(`{
		"data": {
			"models": [
				{"id": "enabled-model", "disabled": false},
				{"id": "disabled-banner-model", "disabled": true},
				{"id": "disabled-cap-model", "disabled": true}
			],
			"productFeaturesConfig": {
				"ModelTrialBanner": {
					"banners": [
						{"modelId": "disabled-banner-model"},
						{"modelId": "active-banner-model"}
					]
				},
				"ModelRateLimitCap": {
					"lines": [
						{"paidId": "disabled-cap-model"},
						{"paidId": "active-cap-model"}
					]
				}
			}
		}
	}`)

	got, err := parseV3Config(body)
	if err != nil {
		t.Fatalf("parseV3Config error: %v", err)
	}
	ids := make(map[string]bool, len(got))
	for _, m := range got {
		ids[m.ID] = true
	}
	if !ids["enabled-model"] || !ids["active-banner-model"] || !ids["active-cap-model"] {
		t.Fatalf("expected active models present, got %+v", got)
	}
	if ids["disabled-banner-model"] {
		t.Fatal("disabled model from data.models[] must not be resurrected by ModelTrialBanner")
	}
	if ids["disabled-cap-model"] {
		t.Fatal("disabled model from data.models[] must not be resurrected by ModelRateLimitCap")
	}
}
