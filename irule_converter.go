package main

import (
	"fmt"
	"regexp"
	"strings"
)

// IRuleSuggestion는 iRule 제안 결과를 담는 구조체입니다.
type IRuleSuggestion struct {
	OriginalPolicy string `json:"originalPolicy"`
	OriginalAction string `json:"originalAction"`
	SuggestedIRule string `json:"suggestedIRule"`
}

// GenerateIRuleSuggestion는 NetScaler Policy와 Action을 기반으로 iRule 초안을 생성합니다.
func GenerateIRuleSuggestion(policy *Entity, action *Entity) (*IRuleSuggestion, error) {
	if policy == nil {
		return nil, fmt.Errorf("policy entity is nil")
	}

	suggestion := &IRuleSuggestion{
		OriginalPolicy: policy.OriginalCommand,
		OriginalAction: "(No action associated)",
	}

	var event, condition, actionBody string

	// NetScaler 표현식을 iRule 조건문으로 변환
	if rule, ok := policy.Attributes["rule"]; ok {
		condition = convertExpressionToIRuleCondition(rule)
	}

	// NetScaler Action을 iRule 실행문으로 변환
	if action != nil {
		suggestion.OriginalAction = action.OriginalCommand
		actionBody = convertActionToIRuleBody(action)
	}

	// 이벤트 결정 (현재는 HTTP_REQUEST로 고정)
	event = "when HTTP_REQUEST"

	// 최종 iRule 조합
	var iruleBuilder strings.Builder
	iruleName := sanitizeF5Name(fmt.Sprintf("irule_%s", policy.ID))
	iruleBuilder.WriteString(fmt.Sprintf("ltm rule %s {\n", iruleName))
	iruleBuilder.WriteString(fmt.Sprintf("    %s {\n", event))
	if condition != "" {
		iruleBuilder.WriteString(fmt.Sprintf("        if { %s } {\n", condition))
		iruleBuilder.WriteString(fmt.Sprintf("            %s\n", actionBody))
		iruleBuilder.WriteString("        }\n")
	} else {
		iruleBuilder.WriteString(fmt.Sprintf("        %s\n", actionBody))
	}
	iruleBuilder.WriteString("    }\n")
	iruleBuilder.WriteString("}")

	suggestion.SuggestedIRule = iruleBuilder.String()

	return suggestion, nil
}

// [수정] convertExpressionToIRuleCondition: 정규식을 사용하여 변환 정확도 향상
func convertExpressionToIRuleCondition(expression string) string {
	// 1. NetScaler 객체를 iRule 변수로 변환
	// 특수 케이스: HTTP.REQ.HEADER("Host") -> [HTTP::host]
	expression = strings.ReplaceAll(expression, `HTTP.REQ.HEADER("Host")`, "[HTTP::host]")

	// 일반 HTTP 헤더: HTTP.REQ.HEADER("HeaderName") -> [HTTP::header "HeaderName"]
	reHeader := regexp.MustCompile(`HTTP\.REQ\.HEADER\("([^"]+)"\)`)
	expression = reHeader.ReplaceAllString(expression, `[HTTP::header "$1"]`)

	expression = strings.ReplaceAll(expression, "HTTP.REQ.URL.PATH", "[HTTP::path]")
	expression = strings.ReplaceAll(expression, "HTTP.REQ.URL.QUERY", "[HTTP::query]")
	expression = strings.ReplaceAll(expression, "HTTP.REQ.URL", "[HTTP::uri]")
	expression = strings.ReplaceAll(expression, "CLIENT.IP.SRC", "[IP::client_addr]")

	// 2. NetScaler 연산자를 iRule 연산자로 변환 (정규식 사용)
	// .EQ("value") -> eq "value"
	reOperator := regexp.MustCompile(`\.(\w+)\(([^)]+)\)`)
	expression = reOperator.ReplaceAllStringFunc(expression, func(match string) string {
		parts := reOperator.FindStringSubmatch(match)
		operator := parts[1]
		argument := parts[2]

		var tclOperator string
		switch operator {
		case "EQ":
			tclOperator = "eq"
		case "CONTAINS":
			tclOperator = "contains"
		case "STARTSWITH":
			tclOperator = "starts_with"
		case "ENDSWITH":
			tclOperator = "ends_with"
		default:
			return match // 지원하지 않는 연산자는 그대로 둠
		}
		return fmt.Sprintf(" %s %s", tclOperator, argument)
	})

	// 3. 논리 연산자 변환
	expression = strings.ReplaceAll(expression, " && ", " and ")
	expression = strings.ReplaceAll(expression, " || ", " or ")

	return strings.TrimSpace(expression)
}

// convertActionToIRuleBody는 NetScaler Action을 iRule 실행문으로 변환합니다.
func convertActionToIRuleBody(action *Entity) string {
	actionType := action.Attributes["type"]
	switch actionType {
	case "insert_http_header":
		headerName := action.Attributes["headerName"]
		expression := convertExpressionToIRuleCondition(action.Attributes["expression"])
		return fmt.Sprintf("HTTP::header insert %s %s", headerName, expression)
	case "redirect":
		location := convertExpressionToIRuleCondition(action.Attributes["expression"])
		return fmt.Sprintf("HTTP::redirect %s", location)
	case "reset":
		return "TCP::reset"
	case "drop":
		return "drop"
	default:
		return fmt.Sprintf("# Unsupported action type: %s", actionType)
	}
}
