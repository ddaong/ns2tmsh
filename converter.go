package main

import (
	"fmt"
	"strconv"
	"strings"
)

// PoolMember는 주소와 우선순위 그룹 정보를 함께 저장하기 위한 구조체입니다.
type PoolMember struct {
	Address  string
	Priority int
}

// ConvertToTmsh는 파싱된 그래프 데이터를 F5 TMSH 명령어로 변환합니다.
func ConvertToTmsh(graph *GraphData) (string, error) {
	tcpProfileMap := make(map[int]string)
	httpProfileMap := make(map[bool]string)

	profiles, profileCount := convertProfiles(graph, tcpProfileMap, httpProfileMap)
	nodes, nodeCount := convertNodes(graph)
	monitors, monitorCount := convertMonitors(graph)
	ciphers, cipherCount := convertCiphers(graph)
	certKeys, certKeyCount := convertCertKeys(graph)
	policies, policyCount := convertPolicies(graph)
	pools, poolCount, persistences, persistenceCount, virtuals, virtualCount := convertVServers(graph, tcpProfileMap, httpProfileMap)

	profiles += certKeys
	profileCount += certKeyCount

	return assembleFinalScript(
		nodeCount, poolCount, virtualCount, monitorCount, profileCount, persistenceCount, cipherCount, policyCount,
		nodes, monitors, ciphers, profiles, persistences, pools, virtuals, policies,
	), nil
}

func convertProfiles(graph *GraphData, tcpProfileMap map[int]string, httpProfileMap map[bool]string) (string, int) {
	var profiles strings.Builder
	var profileCount int

	dsrProfileNeeded := false
	http2ProfileNeeded := false
	for _, entity := range graph.Entities {
		if entity.Type == "lb_vserver" {
			if m, ok := entity.Attributes["m"]; ok && m == "MAC" {
				dsrProfileNeeded = true
			}
			if profileName, ok := entity.Attributes["httpProfileName"]; ok && strings.Contains(profileName, "http2") {
				http2ProfileNeeded = true
			}
		}
	}
	if dsrProfileNeeded {
		profiles.WriteString("# Profile for DSR (nPath) configurations\n")
		profiles.WriteString("create ltm profile fastl4 profile_fastl4_dsr { loose-initiation enabled loose-close enabled }\n")
		profileCount++
	}
	if http2ProfileNeeded {
		profiles.WriteString("# Profile for HTTP/2 enabled Virtual Servers\n")
		profiles.WriteString("create ltm profile http2 profile_http2_default { }\n")
		profileCount++
	}

	for _, entity := range graph.Entities {
		if entity.Type == "lb_vserver" {
			maxTimeout := 0
			insertXFF := false
			needsCustomTcp := false
			needsCustomHttp := false

			for _, rel := range graph.Relations {
				if rel.From == entity.ID && rel.Type == "binds_service" {
					if service, ok := graph.Entities[rel.To]; ok {
						if cltTimeoutStr, ok := service.Attributes["cltTimeout"]; ok {
							if val, err := strconv.Atoi(cltTimeoutStr); err == nil {
								needsCustomTcp = true
								if val > maxTimeout {
									maxTimeout = val
								}
							}
						}
						if svrTimeoutStr, ok := service.Attributes["svrTimeout"]; ok {
							if val, err := strconv.Atoi(svrTimeoutStr); err == nil {
								needsCustomTcp = true
								if val > maxTimeout {
									maxTimeout = val
								}
							}
						}
						if cip, ok := service.Attributes["cip"]; ok && cip == "ENABLED" {
							needsCustomHttp = true
							insertXFF = true
						}
					}
				}
			}

			if needsCustomTcp {
				if _, exists := tcpProfileMap[maxTimeout]; !exists {
					profileName := fmt.Sprintf("profile_tcp_timeout_%d", maxTimeout)
					tcpProfileMap[maxTimeout] = profileName
					profiles.WriteString(fmt.Sprintf("create ltm profile tcp %s { defaults-from tcp idle-timeout %d }\n", profileName, maxTimeout))
					profileCount++
				}
			}
			if needsCustomHttp {
				if _, exists := httpProfileMap[insertXFF]; !exists {
					profileName := fmt.Sprintf("profile_http_xff_%t", insertXFF)
					httpProfileMap[insertXFF] = profileName
					xffOption := "disabled"
					if insertXFF {
						xffOption = "enabled"
					}
					profiles.WriteString(fmt.Sprintf("create ltm profile http %s { defaults-from http insert-xforwarded-for %s }\n", profileName, xffOption))
					profileCount++
				}
			}
		}
	}
	return profiles.String(), profileCount
}

func convertNodes(graph *GraphData) (string, int) {
	var nodes strings.Builder
	var nodeCount int
	for _, entity := range graph.Entities {
		if entity.Type == "server" {
			if ip, ok := entity.Attributes["ipAddress"]; ok {
				nodes.WriteString(fmt.Sprintf("create ltm node %s { address %s }\n", entity.ID, ip))
				nodeCount++
			}
		}
	}
	return nodes.String(), nodeCount
}

func convertMonitors(graph *GraphData) (string, int) {
	var monitors strings.Builder
	var monitorCount int
	for _, entity := range graph.Entities {
		if entity.Type == "lb_monitor" {
			monitorType := "http"
			if t, ok := entity.Attributes["type"]; ok {
				switch strings.ToLower(t) {
				case "tcp", "ping", "dns":
					monitorType = strings.ToLower(t)
				case "http-ecv", "http":
					monitorType = "http"
				}
			}
			var monitorDetails []string
			if monitorType == "http" {
				if httpRequest, ok := entity.Attributes["httpRequest"]; ok {
					monitorDetails = append(monitorDetails, fmt.Sprintf("send \\\"%s HTTP/1.0\\\\r\\\\nConnection: Close\\\\r\\\\n\\\"", httpRequest))
				}
				if respCode, ok := entity.Attributes["respCode"]; ok {
					monitorDetails = append(monitorDetails, fmt.Sprintf("recv \\\"%s\\\"", respCode))
				}
			}
			if destPort, ok := entity.Attributes["destPort"]; ok {
				monitorDetails = append(monitorDetails, fmt.Sprintf("destination *:%s", destPort))
			}
			if len(monitorDetails) > 0 {
				monitors.WriteString(fmt.Sprintf("create ltm monitor %s %s { defaults-from %s %s }\n", monitorType, entity.ID, monitorType, strings.Join(monitorDetails, " ")))
			} else {
				monitors.WriteString(fmt.Sprintf("create ltm monitor %s %s { defaults-from %s }\n", monitorType, entity.ID, monitorType))
			}
			monitorCount++
		}
	}
	return monitors.String(), monitorCount
}

func convertCiphers(graph *GraphData) (string, int) {
	var ciphers strings.Builder
	var cipherCount int
	for _, entity := range graph.Entities {
		if entity.Type == "ssl_cipher" {
			ciphers.WriteString(fmt.Sprintf("create ltm cipher group %s { allow add { f5-secure } }\n", entity.ID))
			cipherCount++
		}
	}
	return ciphers.String(), cipherCount
}

func convertCertKeys(graph *GraphData) (string, int) {
	var profiles strings.Builder
	var profileCount int
	for _, entity := range graph.Entities {
		if entity.Type == "ssl_certKey" {
			profileName := sanitizeF5Name(entity.ID)
			options := "dont-insert-empty-fragments no-ssl no-dtls no-tlsv1.1 single-dh-use no-dtlsv1.2 no-dtlsv1 no-sslv3 no-tlsv1"
			var cipherGroup string
			for _, rel1 := range graph.Relations {
				if rel1.To == entity.ID && rel1.Type == "binds_certkey" {
					vserverID := rel1.From
					for _, rel2 := range graph.Relations {
						if rel2.From == vserverID && rel2.Type == "binds_cipher" {
							cipherGroup = rel2.To
							break
						}
					}
					if cipherGroup != "" {
						break
					}
				}
			}
			var profileCommand strings.Builder
			profileCommand.WriteString(fmt.Sprintf("# MANUAL ACTION REQUIRED: The following profile requires you to manually upload certificate and key files ('%s', '%s') to the F5 device.\n", entity.Attributes["cert"], entity.Attributes["key"]))
			if cipherGroup != "" {
				profileCommand.WriteString(fmt.Sprintf("create ltm profile client-ssl %s { cert-key-chain add { default { cert %s key %s } } ciphers none cipher-group /Common/%s options { %s } }\n", profileName, entity.Attributes["cert"], entity.Attributes["key"], cipherGroup, options))
			} else {
				profileCommand.WriteString(fmt.Sprintf("create ltm profile client-ssl %s { cert-key-chain add { default { cert %s key %s } } ciphers none cipher-group f5-secure options { %s } }\n", profileName, entity.Attributes["cert"], entity.Attributes["key"], options))
			}
			profiles.WriteString(profileCommand.String())
			profileCount++
		}
	}
	return profiles.String(), profileCount
}

func convertPolicies(graph *GraphData) (string, int) {
	var policies strings.Builder
	var policyCount int
	for _, entity := range graph.Entities {
		if entity.Type == "rewrite_policy" || entity.Type == "responder_policy" {
			actionName := entity.Attributes["action"]
			actionCommand := fmt.Sprintf("(action '%s' not found)", actionName)
			if actionEntity, ok := graph.Entities[actionName]; ok {
				actionCommand = actionEntity.OriginalCommand
			}
			policies.WriteString(fmt.Sprintf("# WARNING: NetScaler policy '%s' requires manual conversion to an F5 iRule.\n", entity.ID))
			policies.WriteString(fmt.Sprintf("# Original policy command: %s\n", entity.OriginalCommand))
			policies.WriteString(fmt.Sprintf("# Original action command: %s\n", actionCommand))
			policies.WriteString(fmt.Sprintf("bash -c 'tmsh create ltm rule irule_%s'\n", sanitizeF5Name(entity.ID)))
			policyCount++
		}
	}
	return policies.String(), policyCount
}

func convertVServers(graph *GraphData, tcpProfileMap map[int]string, httpProfileMap map[bool]string) (string, int, string, int, string, int) {
	var pools, persistences, virtuals strings.Builder
	var poolCount, persistenceCount, virtualCount int

	for _, entity := range graph.Entities {
		if entity.Type == "lb_vserver" {
			poolName := sanitizeF5Name(fmt.Sprintf("pool_%s", entity.ID))
			var allMembers []PoolMember
			var allMonitors []string
			primaryMembers, primaryMonitors := getVServerMembersAndMonitors(entity.ID, graph)
			for _, memberAddr := range primaryMembers {
				allMembers = append(allMembers, PoolMember{Address: memberAddr, Priority: 10})
			}
			allMonitors = append(allMonitors, primaryMonitors...)
			for _, rel := range graph.Relations {
				if rel.From == entity.ID && rel.Type == "has_backup" {
					backupVServerID := rel.To
					backupMembers, backupMonitors := getVServerMembersAndMonitors(backupVServerID, graph)
					for _, memberAddr := range backupMembers {
						allMembers = append(allMembers, PoolMember{Address: memberAddr, Priority: 5})
					}
					allMonitors = append(allMonitors, backupMonitors...)
					break
				}
			}

			var loadBalancingMode string
			if lbMethod, ok := entity.Attributes["lbMethod"]; ok {
				switch lbMethod {
				case "ROUNDROBIN":
					loadBalancingMode = "round-robin"
				case "LRTM":
					loadBalancingMode = "fastest-node"
				default:
					loadBalancingMode = "least-connections-member"
				}
			} else {
				loadBalancingMode = "least-connections-member"
			}

			if len(allMembers) > 0 {
				var membersBuilder strings.Builder
				for _, member := range allMembers {
					membersBuilder.WriteString(fmt.Sprintf("%s { priority-group %d } ", member.Address, member.Priority))
				}
				monitorString := ""
				if len(allMonitors) > 0 {
					monitorString = fmt.Sprintf(" monitor %s", strings.Join(getUniqueStrings(allMonitors), " and "))
				}
				poolCommand := fmt.Sprintf("create ltm pool %s { load-balancing-mode %s members add { %s}%s min-active-members 1 }\n", poolName, loadBalancingMode, strings.TrimSpace(membersBuilder.String()), monitorString)
				pools.WriteString(poolCommand)
				poolCount++
			}
			var persistenceProfileName string
			if pType, ok := entity.Attributes["persistenceType"]; ok {
				var f5pType, pOptions string
				switch pType {
				case "COOKIEINSERT":
					f5pType = "cookie"
					pOptions = "defaults-from cookie"
				case "SOURCEIP":
					f5pType = "source-addr"
					pOptions = "defaults-from source_addr"
				case "SSLSESSION":
					f5pType = "ssl"
					pOptions = "defaults-from ssl"
				}
				if f5pType != "" {
					persistenceProfileName = sanitizeF5Name(fmt.Sprintf("persist_%s_%s", strings.ToLower(pType), entity.ID))
					persistences.WriteString(fmt.Sprintf("create ltm persistence %s %s { %s }\n", f5pType, persistenceProfileName, pOptions))
					persistenceCount++
				}
			}

			if ip, ok := entity.Attributes["ipAddress"]; ok && ip != "0.0.0.0" {
				port := entity.Attributes["port"]
				destination := fmt.Sprintf("%s:%s", ip, port)

				isDSR := false
				if m, mOK := entity.Attributes["m"]; mOK && m == "MAC" {
					isDSR = true
				}

				var attachedProfiles []string
				var snatString string

				if isDSR {
					virtuals.WriteString(fmt.Sprintf("# WARNING: DSR (nPath) configuration detected for VS '%s'. Manual verification of server-side configuration is required.\n", entity.ID))
					attachedProfiles = []string{"profile_fastl4_dsr"}
					snatString = " source-address-translation { type none }"
				} else {
					if serviceType, stOK := entity.Attributes["serviceType"]; stOK && serviceType == "ANY" {
						attachedProfiles = []string{"fastl4"}
					} else {
						maxTimeout := 0
						insertXFF := false
						for _, rel := range graph.Relations {
							if rel.From == entity.ID && rel.Type == "binds_service" {
								if service, ok := graph.Entities[rel.To]; ok {
									if cltTimeoutStr, ok := service.Attributes["cltTimeout"]; ok {
										if val, err := strconv.Atoi(cltTimeoutStr); err == nil && val > maxTimeout {
											maxTimeout = val
										}
									}
									if svrTimeoutStr, ok := service.Attributes["svrTimeout"]; ok {
										if val, err := strconv.Atoi(svrTimeoutStr); err == nil && val > maxTimeout {
											maxTimeout = val
										}
									}
									if cip, ok := service.Attributes["cip"]; ok && cip == "ENABLED" {
										insertXFF = true
									}
								}
							}
						}
						if profileName, ok := tcpProfileMap[maxTimeout]; ok {
							attachedProfiles = append(attachedProfiles, profileName)
						} else {
							attachedProfiles = append(attachedProfiles, "tcp")
						}
						if profileName, ok := httpProfileMap[insertXFF]; ok {
							attachedProfiles = append(attachedProfiles, profileName)
						} else {
							attachedProfiles = append(attachedProfiles, "http")
						}
					}

					useSnatAutomap := false
					for _, rel := range graph.Relations {
						if rel.From == entity.ID && rel.Type == "binds_service" {
							if service, ok := graph.Entities[rel.To]; ok {
								if usip, usipOK := service.Attributes["usip"]; usipOK && usip == "NO" {
									useSnatAutomap = true
								}
							}
						}
					}
					if useSnatAutomap {
						snatString = " source-address-translation { type automap }"
					}
				}

				needsServerSsl := false
				for _, rel := range graph.Relations {
					if rel.From == entity.ID {
						if rel.Type == "binds_certkey" {
							profileName := sanitizeF5Name(rel.To)
							profileWithContext := fmt.Sprintf("%s { context clientside }", profileName)
							attachedProfiles = append(attachedProfiles, profileWithContext)
						}
						if rel.Type == "binds_service" {
							if service, ok := graph.Entities[rel.To]; ok {
								if service.Attributes["serviceType"] == "SSL" {
									needsServerSsl = true
								}
							}
						}
					}
				}
				if needsServerSsl {
					attachedProfiles = append(attachedProfiles, "serverssl { serverside }")
				}

				if profileName, ok := entity.Attributes["httpProfileName"]; ok && strings.Contains(profileName, "http2") {
					attachedProfiles = append(attachedProfiles, "profile_http2_default")
				}

				profilesString := strings.Join(attachedProfiles, " ")
				var descriptionString string
				if comment, ok := entity.Attributes["comment"]; ok {
					descriptionString = fmt.Sprintf(" description \"%s\"", comment)
				}
				var persistenceString string
				if persistenceProfileName != "" {
					persistenceString = fmt.Sprintf(" persist replace-all-with { %s }", persistenceProfileName)
				}

				vsCommand := fmt.Sprintf("create ltm virtual %s { destination %s pool %s%s%s profiles add { %s }%s }\n", sanitizeF5Name(entity.ID), destination, poolName, persistenceString, snatString, profilesString, descriptionString)
				virtuals.WriteString(vsCommand)
				virtualCount++
			}
		}
	}
	return pools.String(), poolCount, persistences.String(), persistenceCount, virtuals.String(), virtualCount
}

func assembleFinalScript(
	nodeCount, poolCount, virtualCount, monitorCount, profileCount, persistenceCount, cipherCount, policyCount int,
	nodes, monitors, ciphers, profiles, persistences, pools, virtuals, policies string,
) string {
	var finalScript strings.Builder
	finalScript.WriteString("# F5 TMSH Conversion Script\n")
	finalScript.WriteString("# --- Conversion Summary ---\n")
	finalScript.WriteString(fmt.Sprintf("# LTM Nodes             : %d\n", nodeCount))
	finalScript.WriteString(fmt.Sprintf("# LTM Pools             : %d\n", poolCount))
	finalScript.WriteString(fmt.Sprintf("# LTM Virtual Servers   : %d\n", virtualCount))
	finalScript.WriteString(fmt.Sprintf("# LTM Monitors          : %d\n", monitorCount))
	finalScript.WriteString(fmt.Sprintf("# LTM Profiles          : %d\n", profileCount))
	finalScript.WriteString(fmt.Sprintf("# LTM Persistence       : %d\n", persistenceCount))
	finalScript.WriteString(fmt.Sprintf("# LTM Cipher Groups     : %d\n", cipherCount))
	finalScript.WriteString(fmt.Sprintf("# Policies (Manual)     : %d\n", policyCount))
	finalScript.WriteString("# --------------------------\n")
	if len(nodes) > 0 {
		finalScript.WriteString("\n### LTM Nodes ###\n")
		finalScript.WriteString(nodes)
	}
	if len(monitors) > 0 {
		finalScript.WriteString("\n### LTM Monitors ###\n")
		finalScript.WriteString(monitors)
	}
	if len(ciphers) > 0 {
		finalScript.WriteString("\n### LTM Cipher Groups (from NetScaler Cipher Groups) ###\n")
		finalScript.WriteString(ciphers)
	}
	if len(profiles) > 0 {
		finalScript.WriteString("\n### LTM Profiles ###\n")
		finalScript.WriteString(profiles)
	}
	if len(persistences) > 0 {
		finalScript.WriteString("\n### LTM Persistence Profiles ###\n")
		finalScript.WriteString(persistences)
	}
	if len(pools) > 0 {
		finalScript.WriteString("\n### LTM Pools ###\n")
		finalScript.WriteString(pools)
	}
	if len(virtuals) > 0 {
		finalScript.WriteString("\n### LTM Virtual Servers ###\n")
		finalScript.WriteString(virtuals)
	}
	if len(policies) > 0 {
		finalScript.WriteString("\n### LTM iRules (Manual Conversion Required) ###\n")
		finalScript.WriteString(policies)
	}
	return finalScript.String()
}

func getVServerMembersAndMonitors(vserverID string, graph *GraphData) ([]string, []string) {
	var members, monitors []string
	for _, rel := range graph.Relations {
		if rel.From == vserverID && rel.Type == "binds_service" {
			if service, ok := graph.Entities[rel.To]; ok {
				serverName, port := service.Attributes["serverName"], service.Attributes["port"]
				members = append(members, fmt.Sprintf("%s:%s", serverName, port))
				for _, serviceRel := range graph.Relations {
					if serviceRel.From == service.ID && serviceRel.Type == "uses_monitor" {
						monitors = append(monitors, serviceRel.To)
					}
				}
			}
		}
	}
	return members, monitors
}

func sanitizeF5Name(name string) string {
	r := strings.NewReplacer("*", "star", ".", "_", "#", "_")
	return r.Replace(name)
}

func getUniqueStrings(input []string) []string {
	unique := make(map[string]bool)
	var result []string
	for _, item := range input {
		if !unique[item] {
			unique[item] = true
			result = append(result, item)
		}
	}
	return result
}
