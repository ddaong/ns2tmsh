package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App struct
type App struct {
	ctx    context.Context
	schema Schema
	graph  *GraphData // 파싱된 전체 데이터
}

// [신규] 시각화를 위한 데이터 구조체
type VisualizerNode struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	Attributes map[string]string `json:"attributes"`
}
type VisualizerLink struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Type   string `json:"type"`
}
type VisualizerGraph struct {
	Nodes []VisualizerNode `json:"nodes"`
	Links []VisualizerLink `json:"links"`
}

// EntityInfo struct
type EntityInfo struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// EntityDetail struct
type EntityDetail struct {
	Entity            *Entity    `json:"entity"`
	IncomingRelations []Relation `json:"incomingRelations"`
	OutgoingRelations []Relation `json:"outgoingRelations"`
}

// ConversionResult struct
type ConversionResult struct {
	OriginalCommands string `json:"originalCommands"`
	TmshCommands     string `json:"tmshCommands"`
}

// NewApp creates a new App application struct
func NewApp() *App {
	return &App{}
}

// startup is called when the app starts.
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx

	// 기존 파일 읽기 로직 대신 아래 코드로 변경
	schemaBytes, err := assets.ReadFile("schema.yaml")
	if err != nil {
		runtime.LogError(a.ctx, "FATAL: Failed to read embedded schema.yaml: "+err.Error())
		return
	}

	// schemaBytes를 사용하여 스키마 로드
	schema, err := LoadSchemaFromBytes(schemaBytes) // 새로운 함수 호출
	if err != nil {
		runtime.LogError(a.ctx, "FATAL: Failed to load entity schema: "+err.Error())
		return
	}

	a.schema = schema
	runtime.LogInfo(a.ctx, "Entity schema loaded successfully.")
}

func (a *App) SuggestIRule(policyID string) (*IRuleSuggestion, error) {
	if a.graph == nil {
		return nil, fmt.Errorf("graph not initialized")
	}
	policy, ok := a.graph.Entities[policyID]
	if !ok {
		return nil, fmt.Errorf("policy with id %s not found", policyID)
	}

	// Policy에 연결된 Action을 찾습니다.
	var action *Entity
	for _, rel := range a.graph.Relations {
		if rel.From == policyID && rel.Type == "uses_action" {
			if act, actionOK := a.graph.Entities[rel.To]; actionOK {
				action = act
				break
			}
		}
	}

	// iRule 변환기 호출
	return GenerateIRuleSuggestion(policy, action)
}

// LoadFile loads and parses a NetScaler config file.
func (a *App) LoadFile() (*GraphData, error) {
	filePath, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title:   "Select NetScaler Config File",
		Filters: []runtime.FileFilter{{DisplayName: "Config Files (*.conf, *.txt)", Pattern: "*.conf;*.txt"}},
	})
	if err != nil {
		return nil, err
	}
	if filePath == "" {
		return nil, nil // User cancelled
	}

	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	a.graph, err = ParseConfig(string(content), a.schema)
	if err != nil {
		return nil, err
	}
	return a.graph, nil
}

// SaveFile: 문자열 내용을 파일로 저장합니다.
func (a *App) SaveFile(content string) error {
	defaultFilename := fmt.Sprintf("tmsh_conversion_%s.conf", time.Now().Format("20060102_150405"))
	filePath, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Save TMSH Script",
		DefaultFilename: defaultFilename,
		Filters:         []runtime.FileFilter{{DisplayName: "Config Files (*.conf, *.txt)", Pattern: "*.conf;*.txt"}},
	})
	if err != nil {
		return err
	}
	if filePath == "" {
		return nil // 사용자가 취소한 경우
	}

	return os.WriteFile(filePath, []byte(content), 0644)
}

// GetEntityList returns a sorted list of all parsed entities.
func (a *App) GetEntityList() []EntityInfo {
	if a.graph == nil {
		return nil
	}
	var list []EntityInfo
	for _, entity := range a.graph.Entities {
		list = append(list, EntityInfo{ID: entity.ID, Type: entity.Type})
	}

	sort.Slice(list, func(i, j int) bool {
		if list[i].Type != list[j].Type {
			return list[i].Type < list[j].Type
		}
		return list[i].ID < list[j].ID
	})

	return list
}

// GetEntityDetails returns details for a specific entity.
func (a *App) GetEntityDetails(id string) (*EntityDetail, error) {
	if a.graph == nil {
		return nil, fmt.Errorf("graph not initialized")
	}
	entity, ok := a.graph.Entities[id]
	if !ok {
		return nil, fmt.Errorf("entity with id %s not found", id)
	}

	detail := &EntityDetail{
		Entity:            entity,
		IncomingRelations: []Relation{},
		OutgoingRelations: []Relation{},
	}

	for _, rel := range a.graph.Relations {
		if rel.To == id {
			detail.IncomingRelations = append(detail.IncomingRelations, rel)
		}
		if rel.From == id {
			detail.OutgoingRelations = append(detail.OutgoingRelations, rel)
		}
	}
	return detail, nil
}

func (a *App) GetRelevantTmshCommands(id string) (*ConversionResult, error) {
	if a.graph == nil {
		return nil, fmt.Errorf("graph not initialized")
	}

	relevantIDs := make(map[string]bool)
	queue := []string{id}
	relevantIDs[id] = true

	for len(queue) > 0 {
		currentID := queue[0]
		queue = queue[1:]

		for _, rel := range a.graph.Relations {
			if rel.From == currentID {
				if _, visited := relevantIDs[rel.To]; !visited {
					relevantIDs[rel.To] = true
					queue = append(queue, rel.To)
				}
			}
		}

		if currentEntity, ok := a.graph.Entities[currentID]; ok {
			if currentEntity.Type == "service" {
				if serverName, serverOK := currentEntity.Attributes["serverName"]; serverOK {
					if _, visited := relevantIDs[serverName]; !visited {
						relevantIDs[serverName] = true
					}
				}
			}
		}
	}

	subGraph := &GraphData{
		Entities:  make(map[string]*Entity),
		Relations: []Relation{},
	}
	for entityID := range relevantIDs {
		if entity, ok := a.graph.Entities[entityID]; ok {
			subGraph.Entities[entityID] = entity
		}
	}
	for _, rel := range a.graph.Relations {
		if relevantIDs[rel.From] && relevantIDs[rel.To] {
			subGraph.Relations = append(subGraph.Relations, rel)
		}
	}

	var originalCommandsBuilder strings.Builder
	var sortedEntities []*Entity
	for _, entity := range subGraph.Entities {
		sortedEntities = append(sortedEntities, entity)
	}
	sort.Slice(sortedEntities, func(i, j int) bool {
		if sortedEntities[i].Type != sortedEntities[j].Type {
			return sortedEntities[i].Type < sortedEntities[j].Type
		}
		return sortedEntities[i].ID < sortedEntities[j].ID
	})
	for _, entity := range sortedEntities {
		if entity.OriginalCommand != "" {
			originalCommandsBuilder.WriteString(entity.OriginalCommand + "\n")
		}
	}

	tmshCommands, err := ConvertToTmsh(subGraph)
	if err != nil {
		return nil, err
	}

	result := &ConversionResult{
		OriginalCommands: originalCommandsBuilder.String(),
		TmshCommands:     tmshCommands,
	}

	return result, nil
}

// ConvertToF5Commands converts the entire parsed graph.
func (a *App) ConvertToF5Commands() (string, error) {
	if a.graph == nil {
		return "", fmt.Errorf("graph not initialized")
	}
	return ConvertToTmsh(a.graph)
}

// GetUnparsedLines returns the list of unparsed lines.
func (a *App) GetUnparsedLines() []UnparsedLine {
	if a.graph == nil {
		return nil
	}
	return a.graph.UnparsedLines
}

// [신규 함수] GetGraphForVisualizer: D3.js가 사용할 수 있는 형태로 그래프 데이터를 가공합니다.
func (a *App) GetGraphForVisualizer() (*VisualizerGraph, error) {
	if a.graph == nil {
		return nil, fmt.Errorf("graph not initialized")
	}

	vizGraph := &VisualizerGraph{
		Nodes: []VisualizerNode{},
		Links: []VisualizerLink{},
	}

	for _, entity := range a.graph.Entities {
		vizGraph.Nodes = append(vizGraph.Nodes, VisualizerNode{
			ID:         entity.ID,
			Type:       entity.Type,
			Attributes: entity.Attributes,
		})
	}

	for _, rel := range a.graph.Relations {
		vizGraph.Links = append(vizGraph.Links, VisualizerLink{
			Source: rel.From,
			Target: rel.To,
			Type:   rel.Type,
		})
	}

	// 서비스와 서버 간의 암묵적 관계도 링크로 추가
	for _, entity := range a.graph.Entities {
		if entity.Type == "service" {
			if serverName, ok := entity.Attributes["serverName"]; ok {
				vizGraph.Links = append(vizGraph.Links, VisualizerLink{
					Source: entity.ID,
					Target: serverName,
					Type:   "uses_server",
				})
			}
		}
	}

	return vizGraph, nil
}
