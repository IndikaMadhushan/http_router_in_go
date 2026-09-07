package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type PolicyConfig struct {
	Name    string                 `yaml:"name"`
	Version string                 `yaml:"version"`
	Params  map[string]interface{} `yaml:"params"`
}

type Operation struct {
	Method string `yaml:"method"`
	Path   string `yaml:"path"`
}

type RestApiCRD struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		DisplayName string `yaml:"displayName"`
		Version     string `yaml:"version"`
		Context     string `yaml:"context"`
		Upstream    struct {
			Main struct {
				URL string `yaml:"url"`
			} `yaml:"main"`
		} `yaml:"upstream"`
		Policies   []PolicyConfig `yaml:"policies"`
		Operations []Operation    `yaml:"operations"`
	} `yaml:"spec"`
}

func LoadConfig(filePath string) (*RestApiCRD, error) {
	file, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", filePath, err)
	}

	var crd RestApiCRD
	if err := yaml.Unmarshal(file, &crd); err != nil {
		return nil, fmt.Errorf("failed to unmarshal YAML: %w", err)
	}

	return &crd, nil
}
