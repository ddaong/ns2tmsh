package main

import (
	"bufio"
	"strings"
)

// Entity, Relation, GraphData 구조체 (변경 없음)
type Entity struct {
	ID              string            `json:"id"`
	Type            string            `json:"type"`
	Attributes      map[string]string `json:"attributes"`
	OriginalCommand string            `json:"originalCommand"` // 원본 명령 라인
}
type Relation struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}
// UnparsedLine 구조체 추가 (줄 번호 포함)
type UnparsedLine struct {
	LineNumber int    `json:"lineNumber"`
	Content    string `json:"content"`
}

type GraphData struct {
	Entities      map[string]*Entity `json:"entities"`
	Relations     []Relation         `json:"relations"`
	UnparsedLines []UnparsedLine     `json:"unparsedLines"` // 파싱되지 않은 라인 목록 (줄 번호 포함)
}

func splitCommand(line string) []string {
	var result []string
	var current strings.Builder
	inQuote := false
	for i, r := range line {
		if r == '"' {
			inQuote = !inQuote
		} else if r == ' ' && !inQuote {
			if current.Len() > 0 {
				result = append(result, current.String())
				current.Reset()
			}
		} else {
			if r == '\\' && i+1 < len(line) && line[i+1] == '"' {
				continue
			}
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		result = append(result, current.String())
	}
	return result
}

func ParseConfig(configText string, schema Schema) (*GraphData, error) {
	graph := &GraphData{
		Entities:      make(map[string]*Entity),
		Relations:     []Relation{},
		UnparsedLines: []UnparsedLine{},
	}
	scanner := bufio.NewScanner(strings.NewReader(configText))
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		fields := splitCommand(line)

		if len(fields) < 2 {
			graph.UnparsedLines = append(graph.UnparsedLines, UnparsedLine{LineNumber: lineNumber, Content: line})
			continue
		}
		command := fields[0]
		entityType, argStartIndex := determineEntityTypeAndStartIndex(fields, schema)

		if entityType == "" {
			graph.UnparsedLines = append(graph.UnparsedLines, UnparsedLine{LineNumber: lineNumber, Content: line})
			continue
		}
		if schemaEntry, ok := schema[entityType]; ok {
			switch command {
			case "add":
				parseAddCommand(fields, line, entityType, argStartIndex, schemaEntry, graph)
			case "bind", "link":
				parseRelationCommand(fields, entityType, argStartIndex, schemaEntry, graph)
			case "set":
				parseSetCommand(fields, entityType, argStartIndex, graph)
			default:
				graph.UnparsedLines = append(graph.UnparsedLines, UnparsedLine{LineNumber: lineNumber, Content: line})
			}
		} else {
			graph.UnparsedLines = append(graph.UnparsedLines, UnparsedLine{LineNumber: lineNumber, Content: line})
		}
	}
	return graph, nil
}

func determineEntityTypeAndStartIndex(fields []string, schema Schema) (string, int) {
	command := fields[0]
	if (command == "set" || command == "bind" || command == "unbind") && len(fields) > 2 {
		combinedType := fields[1] + " " + fields[2]
		lookupKey := strings.ReplaceAll(combinedType, " ", "_")
		if _, ok := schema[lookupKey]; ok {
			return lookupKey, 4
		}
		singleTypeFromCombined := fields[2]
		if _, ok := schema[singleTypeFromCombined]; ok {
			return singleTypeFromCombined, 4
		}
	}

	if len(fields) > 2 {
		combinedType := fields[1] + " " + fields[2]
		lookupKey := strings.ReplaceAll(combinedType, " ", "_")
		if _, ok := schema[lookupKey]; ok {
			return lookupKey, 4
		}
	}
	if len(fields) > 1 {
		singleType := fields[1]
		if _, ok := schema[singleType]; ok {
			return singleType, 3
		}
	}
	return "", 0
}

func parseAddCommand(fields []string, originalLine, entityType string, argStartIndex int, schemaEntry EntitySchema, graph *GraphData) {
	entityID := fields[argStartIndex-1]
	entity := &Entity{
		ID:              entityID,
		Type:            entityType,
		Attributes:      make(map[string]string),
		OriginalCommand: originalLine,
	}
	entity.Attributes[schemaEntry.KeyAttribute] = entityID

	posArgs := fields[argStartIndex:]
	keywordArgsStartIndex := 0

	if entityType == "server" && len(posArgs) > 0 && !strings.HasPrefix(posArgs[0], "-") {
		entity.Attributes["ipAddress"] = posArgs[0]
		keywordArgsStartIndex = 1
	}

	for _, attrName := range schemaEntry.Attributes {
		if attrName == schemaEntry.KeyAttribute {
			continue
		}
		if len(posArgs) > keywordArgsStartIndex && !strings.HasPrefix(posArgs[keywordArgsStartIndex], "-") {
			entity.Attributes[attrName] = posArgs[keywordArgsStartIndex]
			keywordArgsStartIndex++
		} else {
			break
		}
	}

	for i := keywordArgsStartIndex; i < len(posArgs); i++ {
		if !strings.HasPrefix(posArgs[i], "-") {
			continue
		}
		keyword := posArgs[i]
		attrName := strings.TrimPrefix(keyword, "-")
		var value string
		if i+1 < len(posArgs) && !strings.HasPrefix(posArgs[i+1], "-") {
			value = strings.TrimSpace(posArgs[i+1])
			i++
		} else {
			value = "ENABLED"
		}

		isRelation := false
		for _, relSchema := range schemaEntry.Relations {
			if relSchema.TargetKeyword == keyword {
				relation := Relation{From: entityID, To: value, Type: relSchema.Type}
				graph.Relations = append(graph.Relations, relation)
				isRelation = true
				break
			}
		}

		if !isRelation {
			entity.Attributes[attrName] = value
		}
	}
	graph.Entities[entityID] = entity

	// [수정] 스키마를 기반으로 속성 기반의 암묵적 관계(예: policy의 action)를 생성합니다.
	for _, relSchema := range schemaEntry.Relations {
		// TargetKeyword가 없고, command가 "add ..."로 시작하는 경우 (예: "add responder policy")
		if relSchema.TargetKeyword == "" && strings.HasPrefix(relSchema.Command, "add ") {
			if relSchema.Type == "uses_action" {
				if actionName, ok := entity.Attributes["action"]; ok {
					// builtinAction이 아니거나 없는 경우에만 관계를 생성
					if builtin, hasBuiltin := entity.Attributes["builtinAction"]; !hasBuiltin || actionName != builtin {
						relation := Relation{From: entity.ID, To: actionName, Type: relSchema.Type}
						graph.Relations = append(graph.Relations, relation)
					}
				}
			}
		}
	}
}

func parseRelationCommand(fields []string, _ string, argStartIndex int, schemaEntry EntitySchema, graph *GraphData) {
	if len(fields) < argStartIndex {
		return
	}
	sourceID := fields[argStartIndex-1]
	args := fields[argStartIndex:]

	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		targetID := args[0]
		for _, relSchema := range schemaEntry.Relations {
			if relSchema.TargetKeyword == "" {
				relation := Relation{From: sourceID, To: targetID, Type: relSchema.Type}
				graph.Relations = append(graph.Relations, relation)
				break
			}
		}
	}

	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			keyword := args[i]
			if i+1 < len(args) {
				targetID := args[i+1]
				for _, relSchema := range schemaEntry.Relations {
					if relSchema.TargetKeyword == keyword {
						relation := Relation{From: sourceID, To: targetID, Type: relSchema.Type}
						graph.Relations = append(graph.Relations, relation)
						break
					}
				}
				i++
			}
		}
	}
}

func parseSetCommand(fields []string, _ string, argStartIndex int, graph *GraphData) {
	if len(fields) < argStartIndex {
		return
	}
	entityID := fields[argStartIndex-1]

	if entity, ok := graph.Entities[entityID]; ok {
		posArgs := fields[argStartIndex:]
		for i := 0; i < len(posArgs); i++ {
			if strings.HasPrefix(posArgs[i], "-") {
				attrName := strings.TrimPrefix(posArgs[i], "-")
				if i+1 < len(posArgs) && !strings.HasPrefix(posArgs[i+1], "-") {
					entity.Attributes[attrName] = posArgs[i+1]
					i++
				} else {
					entity.Attributes[attrName] = "ENABLED"
				}
			}
		}
	}
}
