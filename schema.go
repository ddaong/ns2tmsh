package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// dynamic_profiles의 각 항목을 담을 구조체
type DynamicProfileRule struct {
	ProfileType  string            `yaml:"profile_type"   json:"profileType"`
	AttributeMap map[string]string `yaml:"attribute_map"  json:"attributeMap"`
}

// [수정] F5MappingSchema 구조체에 RelationMap 필드 추가
type F5MappingSchema struct {
	ObjectType      string               `yaml:"object_type"      json:"objectType"`
	UseCipherGroup  string               `yaml:"use_cipher_group" json:"useCipherGroup"`
	GenerationRules []GenerationRule     `yaml:"generation_rules" json:"generationRules"`
	RelationMap     map[string]string    `yaml:"relation_map"     json:"relationMap"` // << 여기가 추가된 부분입니다.
	DynamicProfiles []DynamicProfileRule `yaml:"dynamic_profiles" json:"dynamicProfiles"`
}

// GenerationRule 구조체 (변경 없음)
type GenerationRule struct {
	ObjectType           string            `yaml:"object_type"            json:"objectType"`
	NamingConvention     string            `yaml:"naming_convention"      json:"namingConvention"`
	MemberSourceRelation string            `yaml:"member_source_relation" json:"memberSourceRelation"`
	MemberAttributeMap   map[string]string `yaml:"member_attribute_map"   json:"memberAttributeMap"`
}

// RelationSchema 구조체 (변경 없음)
type RelationSchema struct {
	Type          string `yaml:"type"            json:"type"`
	TargetEntity  string `yaml:"target_entity"   json:"targetEntity"`
	Command       string `yaml:"command"         json:"command"`
	TargetKeyword string `yaml:"target_keyword"  json:"targetKeyword"`
}

// EntitySchema 구조체 (변경 없음)
type EntitySchema struct {
	KeyAttribute string           `yaml:"key_attribute"  json:"keyAttribute"`
	Attributes   []string         `yaml:"attributes"     json:"attributes"`
	Relations    []RelationSchema `yaml:"relations"      json:"relations"`
	F5Mapping    F5MappingSchema  `yaml:"f5_mapping"     json:"f5Mapping"`
}

// Schema 맵 (변경 없음)
type Schema map[string]EntitySchema

// LoadSchema 함수 (변경 없음)
func LoadSchema(filePath string) (Schema, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read schema file: %w", err)
	}

	schema := make(Schema)
	ext := filepath.Ext(filePath)

	switch ext {
	case ".yaml", ".yml":
		err = yaml.Unmarshal(data, &schema)
		if err != nil {
			return nil, fmt.Errorf("failed to unmarshal YAML: %w", err)
		}
	case ".json":
		err = json.Unmarshal(data, &schema)
		if err != nil {
			return nil, fmt.Errorf("failed to unmarshal JSON: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported schema file format: %s", ext)
	}

	return schema, nil
}

func LoadSchemaFromBytes(data []byte) (Schema, error) {
	schema := make(Schema)
	err := yaml.Unmarshal(data, &schema)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal YAML from bytes: %w", err)
	}
	return schema, nil
}
