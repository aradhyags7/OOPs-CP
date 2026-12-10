#include "FirewallEngine.hpp"
#include "BenchmarkRunner.hpp"
#include "SimulationRunner.hpp"
#include "ConfigurationManager.hpp"
#include "PacketGenerator.hpp"
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>

using namespace std;

void displayMenu() {
    std::cout << "\n========================================================================\n";
    std::cout << "                 FIREWALL RULE ENGINE - C++17 OOP                       \n";
    std::cout << "========================================================================\n";
    std::cout << " 1. Display Active Security Rules\n";
    std::cout << " 2. Add New Security Policy Rule\n";
    std::cout << " 3. Modify Rule Priority (Auto-Resorts)\n";
    std::cout << " 4. Enable / Disable Rule\n";
    std::cout << " 5. Delete Security Rule\n";
    std::cout << " 6. Test Single Packet Inspection\n";
    std::cout << " 7. Run Demonstration Scenarios (Scenarios A - G)\n";
    std::cout << " 8. View Firewall Telemetry & Statistics\n";
    std::cout << " 9. Load Rules from Configuration File (Transactional)\n";
    std::cout << " 10. Save Rules to Configuration File\n";
    std::cout << " 11. Run Built-in Unit Test Suite\n";
    std::cout << " 12. Exit\n";
    std::cout << "========================================================================\n";
    std::cout << " Select an option (1-12): ";
}

void printRulesTable(const RuleManager& rm, Decision defaultPolicy) {
    std::cout << "\n========================================================================================================\n";
    std::cout << "                                      CONFIGURED FIREWALL POLICIES                                      \n";
    std::cout << "========================================================================================================\n";
    std::cout << std::left << std::setw(6) << "ID"
              << std::setw(10) << "Priority"
              << std::setw(10) << "Status"
              << std::setw(10) << "Action"
              << std::setw(28) << "Name"
              << "Matching Conditions\n";
    std::cout << "--------------------------------------------------------------------------------------------------------\n";

    if (rm.size() == 0) {
        std::cout << "  (No security rules configured. All traffic falls back to default policy)\n";
    } else {
        for (const auto& r : rm.getRules()) {
            std::cout << std::left << std::setw(6) << r.getId()
                      << std::setw(10) << r.getPriority()
                      << std::setw(10) << (r.isEnabled() ? "ENABLED" : "DISABLED")
                      << std::setw(10) << r.getActionString()
                      << std::setw(28) << r.getName()
                      << r.getConditionsSummary() << "\n";
        }
    }
    std::cout << "--------------------------------------------------------------------------------------------------------\n";
    std::cout << " System Default Policy: " << AuditLogger::decisionToString(defaultPolicy)
              << " (Applies to all unmatched packets)\n";
    std::cout << "========================================================================================================\n\n";
}

void handleManualPacket(FirewallEngine& engine) {
    std::cout << "\nEnter Packet Details for Inspection:\n";
    std::string srcIP, dstIP, protoStr, dirStr;
    uint16_t srcPort = 0, dstPort = 0;

    std::cout << " Source IPv4 (e.g. 192.168.1.50): ";
    std::cin >> srcIP;
    std::cout << " Destination IPv4 (e.g. 10.0.0.1): ";
    std::cin >> dstIP;
    std::cout << " Protocol (TCP, UDP, ICMP): ";
    std::cin >> protoStr;

    Protocol proto = Protocol::TCP;
    if (protoStr == "UDP") proto = Protocol::UDP;
    else if (protoStr == "ICMP") proto = Protocol::ICMP;

    if (proto != Protocol::ICMP) {
        std::cout << " Source Port (0-65535): ";
        std::cin >> srcPort;
        std::cout << " Destination Port (0-65535): ";
        std::cin >> dstPort;
    }

    std::cout << " Direction (INBOUND, OUTBOUND): ";
    std::cin >> dirStr;
    Direction dir = (dirStr == "OUTBOUND") ? Direction::OUTBOUND : Direction::INBOUND;

    try {
        Packet pkt(999, Packet::parseIPv4(srcIP), Packet::parseIPv4(dstIP), srcPort, dstPort, proto, dir, 512, 0.0);
        engine.setVerbose(true);
        EvaluationResult res = engine.processPacket(pkt);
        engine.setVerbose(false);

        std::cout << "\n=================== FINAL INSPECTION VERDICT ===================\n";
        std::cout << " Packet:   " << pkt.toString() << "\n";
        std::cout << " Verdict:  " << AuditLogger::decisionToString(res.finalDecision) << "\n";
        std::cout << " Rule ID:  " << res.matchedRuleId << " (" << res.matchedRuleName << ")\n";
        std::cout << " Reason:   " << res.reason << "\n";
        if (!res.loggedRuleIds.empty()) {
            std::cout << " Log Taps: Triggered Rule(s) ";
            for (int id : res.loggedRuleIds) std::cout << "#" << id << " ";
            std::cout << "\n";
        }
        std::cout << "================================================================\n";
    } catch (const std::exception& e) {
        std::cerr << "[Error] Failed to process packet: " << e.what() << "\n";
    }
}

static std::string jsonString(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (unsigned char ch : value) {
        switch (ch) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (ch < 0x20) {
                    out << "\\u00" << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(ch);
                } else {
                    out << static_cast<char>(ch);
                }
        }
    }
    out << '"';
    return out.str();
}

static int jsonError(const std::string& message) {
    std::cout << "{\"status\": \"error\", \"message\": " << jsonString(message) << "}\n";
    return 1;
}

static void writeJsonPacket(const Packet& packet) {
    std::cout << "{\"srcIP\": " << jsonString(Packet::ipToString(packet.srcIP))
              << ", \"dstIP\": " << jsonString(Packet::ipToString(packet.dstIP))
              << ", \"srcPort\": " << packet.srcPort
              << ", \"dstPort\": " << packet.dstPort
              << ", \"protocol\": " << jsonString(packet.getProtocolString())
              << ", \"direction\": " << jsonString(packet.getDirectionString()) << "}";
}

static void writeJsonVerdict(const EvaluationResult& result) {
    std::cout << "\"decision\": " << jsonString(AuditLogger::decisionToString(result.finalDecision))
              << ", \"matchedRuleId\": " << result.matchedRuleId
              << ", \"matchedRuleName\": " << jsonString(result.matchedRuleName)
              << ", \"reason\": " << jsonString(result.reason)
              << ", \"loggedRuleIds\": [";
    for (size_t i = 0; i < result.loggedRuleIds.size(); ++i) {
        if (i > 0) std::cout << ", ";
        std::cout << result.loggedRuleIds[i];
    }
    std::cout << "]";
}

static const char* ruleOutcomeName(RuleOutcome outcome) {
    switch (outcome) {
        case RuleOutcome::Disabled: return "DISABLED";
        case RuleOutcome::NoMatch: return "NO_MATCH";
        case RuleOutcome::Logged: return "LOGGED";
        case RuleOutcome::Terminal: return "TERMINAL";
    }
    return "";
}

static void writeJsonTrace(const std::vector<RuleEvaluation>& trace) {
    std::cout << "[";
    for (size_t i = 0; i < trace.size(); ++i) {
        const auto& step = trace[i];
        if (i > 0) std::cout << ", ";
        std::cout << "{\"id\": " << step.id
                  << ", \"priority\": " << step.priority
                  << ", \"name\": " << jsonString(step.name)
                  << ", \"action\": " << jsonString(step.action)
                  << ", \"outcome\": " << jsonString(ruleOutcomeName(step.outcome))
                  << ", \"conditions\": [";
        for (size_t j = 0; j < step.conditions.size(); ++j) {
            const auto& condition = step.conditions[j];
            if (j > 0) std::cout << ", ";
            std::cout << "{\"description\": " << jsonString(condition.description)
                      << ", \"matched\": " << (condition.matched ? "true" : "false") << "}";
        }
        std::cout << "]}";
    }
    std::cout << "]";
}

static ActionType parseAction(const std::string& action) {
    if (action == "ALLOW") return ActionType::ALLOW;
    if (action == "BLOCK") return ActionType::BLOCK;
    if (action == "REJECT") return ActionType::REJECT;
    if (action == "LOG") return ActionType::LOG;
    throw std::invalid_argument("Unknown rule action: " + action);
}

static void addRuleConditions(FirewallRule& rule, int argc, char* argv[]) {
    if (std::string(argv[6]) == "--conditions") {
        for (int i = 7; i < argc; ++i) {
            rule.addCondition(ConfigurationManager::parseCondition(argv[i]));
        }
        return;
    }

    // Keep the original positional JSON CLI syntax available.
    const std::string protocol = argv[6];
    const std::string port = argv[7];
    const std::string cidr = argv[8];
    const std::string direction = argv[9];
    if (protocol != "ANY") rule.addCondition(ConfigurationManager::parseCondition("PROTO " + protocol));
    if (port != "0") rule.addCondition(ConfigurationManager::parseCondition("PORT DST " + port));
    if (cidr != "ANY" && !cidr.empty()) rule.addCondition(ConfigurationManager::parseCondition("IP SRC " + cidr));
    if (direction != "ANY") rule.addCondition(ConfigurationManager::parseCondition("DIR " + direction));
}

static int runJsonBenchmark(int argc, char* argv[], const std::string& policyFile) {
    if (argc != 5) return jsonError("Usage: --json-benchmark <study> <packets> <trials>");
    const std::string study = argv[2];
    try {
        size_t consumed = 0;
        const auto packets = std::stoull(argv[3], &consumed);
        if (argv[3][consumed] != '\0' || packets < 10000 || packets > 100000) {
            return jsonError("Benchmark packet count must be from 10000 through 100000");
        }
        const auto trials = std::stoull(argv[4], &consumed);
        if (argv[4][consumed] != '\0' || (trials != 3 && trials != 5 && trials != 7)) {
            return jsonError("Choose 3, 5 or 7 trials");
        }
        const auto results = runBenchmarkStudy(study, packets, trials, policyFile);
        std::cout << std::setprecision(12) << "{\"status\":\"success\",\"study\":" << jsonString(study)
                  << ",\"basePackets\":" << packets << ",\"trials\":" << trials << ",\"cases\":[";
        for (size_t i = 0; i < results.size(); ++i) {
            if (i > 0) std::cout << ',';
            const auto& item = results[i];
            std::cout << "{\"label\":" << jsonString(item.label)
                      << ",\"value\":" << item.value
                      << ",\"packetCount\":" << item.packetCount
                      << ",\"ruleCount\":" << item.ruleCount
                      << ",\"enabledRules\":" << item.enabledRules
                      << ",\"rulesVisited\":" << item.work.rulesVisited
                      << ",\"conditionsChecked\":" << item.work.conditionsChecked
                      << ",\"allowed\":" << item.verdicts.getPacketsAllowed()
                      << ",\"blocked\":" << item.verdicts.getPacketsBlocked()
                      << ",\"rejected\":" << item.verdicts.getPacketsRejected()
                      << ",\"defaultHits\":" << item.verdicts.getDefaultPolicyHits()
                      << ",\"logEvents\":" << item.verdicts.getLoggingEventsRecorded()
                      << ",\"trialSeconds\":[";
            for (size_t j = 0; j < item.trialSeconds.size(); ++j) {
                if (j > 0) std::cout << ',';
                std::cout << item.trialSeconds[j];
            }
            std::cout << "]}";
        }
        std::cout << "]}\n";
        return 0;
    } catch (const std::exception& error) {
        return jsonError(error.what());
    }
}

int handleJsonCli(int argc, char* argv[]) {
    const std::string cmd = argv[1];
    const std::string confPath = "rules/sample_rules.conf";
    if (cmd == "--json-benchmark") return runJsonBenchmark(argc, argv, confPath);

    RuleManager ruleManager;
    FirewallEngine engine(ruleManager, cmd == "--json-inspect");

    std::string statsPath = "state/engine_stats.conf";
    std::string err;
    if (cmd != "--json-scenario" && cmd != "--json-stats" && cmd != "--json-reset-stats"
        && !ConfigurationManager::loadConfiguration(confPath, ruleManager, err)) {
        return jsonError("Could not load firewall rules: " + err);
    }
    engine.getLogger().setConsoleOutput(false);
    const auto saveRules = [&] { return ConfigurationManager::saveConfiguration(confPath, ruleManager, err); };

    if (cmd == "--json-rules") {
        std::cout << "{\n  \"status\": \"success\",\n  \"defaultPolicy\": \""
                  << AuditLogger::decisionToString(engine.getDefaultPolicy()) << "\",\n  \"rules\": [\n";
        const auto& rules = ruleManager.getRules();
        for (size_t i = 0; i < rules.size(); ++i) {
            const auto& r = rules[i];
            std::cout << "    {\n"
                      << "      \"id\": " << r.getId() << ",\n"
                      << "      \"priority\": " << r.getPriority() << ",\n"
                      << "      \"enabled\": " << (r.isEnabled() ? "true" : "false") << ",\n"
                      << "      \"action\": \"" << r.getActionString() << "\",\n"
                      << "      \"name\": " << jsonString(r.getName()) << ",\n"
                      << "      \"conditions\": " << jsonString(r.getConditionsSummary()) << ",\n"
                      << "      \"conditionSpecs\": [";
            const auto& conditions = r.getConditions();
            for (size_t j = 0; j < conditions.size(); ++j) {
                if (j > 0) std::cout << ", ";
                std::cout << jsonString(ConfigurationManager::describeCondition(*conditions[j]));
            }
            std::cout << "]\n    }" << (i + 1 < rules.size() ? "," : "") << "\n";
        }
        std::cout << "  ]\n}\n";
        return 0;
    }

    if (cmd == "--json-inspect") {
        if (argc < 8) {
            std::cout << "{\"status\": \"error\", \"message\": \"Usage: --json-inspect <srcIP> <dstIP> <srcPort> <dstPort> <proto> <dir>\"}\n";
            return 1;
        }
        try {
            const std::string protoStr = argv[6];
            const std::string dirStr = argv[7];
            if (protoStr != "TCP" && protoStr != "UDP" && protoStr != "ICMP") {
                return jsonError("Protocol must be TCP, UDP or ICMP");
            }
            if (dirStr != "INBOUND" && dirStr != "OUTBOUND") {
                return jsonError("Direction must be INBOUND or OUTBOUND");
            }
            auto parsePort = [](const std::string& text) {
                size_t consumed = 0;
                int port = std::stoi(text, &consumed);
                if (consumed != text.size() || port < 0 || port > 65535) {
                    throw std::invalid_argument("Ports must be integers from 0 through 65535");
                }
                return static_cast<uint16_t>(port);
            };
            auto srcPort = parsePort(argv[4]);
            auto dstPort = parsePort(argv[5]);
            Protocol proto = Protocol::TCP;
            if (protoStr == "UDP") proto = Protocol::UDP;
            if (protoStr == "ICMP") {
                proto = Protocol::ICMP;
                srcPort = dstPort = 0;
            }
            const Direction dir = dirStr == "OUTBOUND" ? Direction::OUTBOUND : Direction::INBOUND;

            engine.getStatistics().loadFromFile(statsPath);
            Packet pkt(engine.getStatistics().getPacketsProcessed() + 1,
                       Packet::parseIPv4(argv[2]), Packet::parseIPv4(argv[3]),
                       srcPort, dstPort, proto, dir, 512, 0.0);
            std::vector<RuleEvaluation> trace;
            const EvaluationResult result = engine.processPacket(pkt, &trace);
            if (!engine.getStatistics().saveToFile(statsPath)) {
                return jsonError("Could not save firewall statistics");
            }

            std::cout << "{\"status\": \"success\", \"packetId\": " << pkt.id << ", \"packet\": ";
            writeJsonPacket(pkt);
            std::cout << ", ";
            writeJsonVerdict(result);
            std::cout << ", \"remainingRules\": " << ruleManager.size() - trace.size() << ", \"trace\": ";
            writeJsonTrace(trace);
            std::cout << "}\n";
            return 0;
        } catch (const std::exception& e) {
            return jsonError(e.what());
        }
    }

    if (cmd == "--json-stats") {
        engine.getStatistics().loadFromFile(statsPath);
        const auto& stats = engine.getStatistics();
        std::cout << "{\n  \"status\": \"success\",\n"
                  << "  \"packetsProcessed\": " << stats.getPacketsProcessed() << ",\n"
                  << "  \"packetsAllowed\": " << stats.getPacketsAllowed() << ",\n"
                  << "  \"packetsBlocked\": " << stats.getPacketsBlocked() << ",\n"
                  << "  \"packetsRejected\": " << stats.getPacketsRejected() << ",\n"
                  << "  \"loggingEvents\": " << stats.getLoggingEventsRecorded() << ",\n"
                  << "  \"defaultPolicyHits\": " << stats.getDefaultPolicyHits() << ",\n"
                  << "  \"totalBytes\": " << stats.getTotalBytesProcessed() << ",\n"
                  << "  \"ruleHitCounts\": {\n";
        const auto& hits = stats.getRuleHitCounts();
        size_t count = 0;
        for (const auto& kv : hits) {
            std::cout << "    \"" << kv.first << "\": " << kv.second
                      << (++count < hits.size() ? "," : "") << "\n";
        }
        std::cout << "  }\n}\n";
        return 0;
    }

    if (cmd == "--json-reset-stats") {
        engine.getStatistics().reset();
        if (!engine.getStatistics().saveToFile(statsPath)) {
            return jsonError("Could not reset firewall statistics");
        }
        std::cout << "{\"status\": \"success\", \"message\": \"Statistics reset to zero\"}\n";
        return 0;
    }

    if (cmd == "--json-scenario") {
        const std::string sc = argc > 2 ? argv[2] : "G";
        if (sc.size() != 1 || sc[0] < 'A' || sc[0] > 'G') {
            return jsonError("Scenario must be A through G");
        }
        size_t count = 50000;
        if (sc == "G") {
            try {
                if (argc > 3) {
                    size_t consumed = 0;
                    count = std::stoull(argv[3], &consumed);
                    if (argv[3][consumed] != '\0' || count < 10 || count > 500000) {
                        return jsonError("Benchmark packet count must be from 10 through 500000");
                    }
                }
            } catch (const std::exception&) {
                return jsonError("Benchmark packet count must be from 10 through 500000");
            }
            if (!ConfigurationManager::loadConfiguration(confPath, ruleManager, err)) {
                return jsonError("Could not load firewall rules: " + err);
            }
        }

        std::vector<ScenarioObservation> observations;
        SimulationRunner runner(engine, &observations);
        ConfigurationTrial configTrial{};
        double evaluationSeconds = 0.0;
        auto* stdoutBuffer = std::cout.rdbuf(std::cerr.rdbuf());
        const auto start = std::chrono::steady_clock::now();
        if (sc == "A") runner.runScenarioA_BasicFiltering();
        else if (sc == "B") runner.runScenarioB_PortFiltering();
        else if (sc == "C") runner.runScenarioC_RulePriority();
        else if (sc == "D") runner.runScenarioD_SubnetFiltering();
        else if (sc == "E") runner.runScenarioE_AuditLogging();
        else if (sc == "F") configTrial = runner.runScenarioF_ConfigurationPersistence();
        else evaluationSeconds = runner.runScenarioG_BatchBenchmark(count);
        const std::chrono::duration<double> elapsed = std::chrono::steady_clock::now() - start;
        std::cout.rdbuf(stdoutBuffer);

        const double seconds = sc == "G" ? evaluationSeconds : elapsed.count();
        const auto& stats = engine.getStatistics();
        const bool measured = sc == "G" && seconds > 0.0;
        const double pps = measured ? static_cast<double>(stats.getPacketsProcessed()) / seconds : 0.0;

        std::cout << std::defaultfloat << std::setprecision(10)
                  << "{\n  \"status\": \"success\",\n"
                  << "  \"scenario\": \"" << sc << "\",\n"
                  << "  \"elapsedSeconds\": " << seconds << ",\n"
                  << "  \"throughputPps\": " << pps << ",\n"
                  << "  \"ruleCount\": " << ruleManager.size() << ",\n"
                  << "  \"packetsProcessed\": " << stats.getPacketsProcessed() << ",\n"
                  << "  \"packetsAllowed\": " << stats.getPacketsAllowed() << ",\n"
                  << "  \"packetsBlocked\": " << stats.getPacketsBlocked() << ",\n"
                  << "  \"packetsRejected\": " << stats.getPacketsRejected() << ",\n"
                  << "  \"defaultPolicyHits\": " << stats.getDefaultPolicyHits() << ",\n"
                  << "  \"loggingEvents\": " << stats.getLoggingEventsRecorded() << ",\n"
                  << "  \"ruleHitCounts\": {\n";
        const auto& hits = stats.getRuleHitCounts();
        size_t hCount = 0;
        for (const auto& kv : hits) {
            std::cout << "    \"" << kv.first << "\": " << kv.second
                      << (++hCount < hits.size() ? "," : "") << "\n";
        }
        std::cout << "  },\n  \"observations\": [";
        for (size_t i = 0; i < observations.size(); ++i) {
            const auto& observation = observations[i];
            if (i > 0) std::cout << ", ";
            std::cout << "{\"label\": " << jsonString(observation.label) << ", \"packet\": ";
            writeJsonPacket(observation.packet);
            std::cout << ", ";
            writeJsonVerdict(observation.result);
            std::cout << "}";
        }
        std::cout << "]";
        if (sc == "F") {
            std::cout << ",\n  \"configuration\": {"
                      << "\"validLoaded\": " << (configTrial.validLoaded ? "true" : "false")
                      << ", \"invalidRejected\": " << (configTrial.invalidRejected ? "true" : "false")
                      << ", \"rulesBefore\": " << configTrial.rulesBefore
                      << ", \"rulesAfter\": " << configTrial.rulesAfter
                      << ", \"diagnostic\": " << jsonString(configTrial.diagnostic) << "}";
        }
        std::cout << "\n}\n";
        return 0;
    }

    if (cmd == "--json-toggle-rule") {
        if (argc < 4) {
            std::cout << "{\"status\": \"error\", \"message\": \"Usage: --json-toggle-rule <id> <0|1>\"}\n";
            return 1;
        }
        int rId = std::stoi(argv[2]);
        bool enable = (std::stoi(argv[3]) != 0);
        if (!ruleManager.setRuleEnabled(rId, enable)) {
            std::cout << "{\"status\": \"error\", \"message\": \"Rule ID not found\"}\n";
            return 1;
        }
        if (!saveRules()) return jsonError(err);
        std::cout << "{\"status\": \"success\", \"ruleId\": " << rId << ", \"enabled\": " << (enable ? "true" : "false") << "}\n";
        return 0;
    }

    if (cmd == "--json-set-priority") {
        if (argc < 4) {
            std::cout << "{\"status\": \"error\", \"message\": \"Usage: --json-set-priority <id> <priority>\"}\n";
            return 1;
        }
        int rId = std::stoi(argv[2]);
        int prio = std::stoi(argv[3]);
        if (!ruleManager.modifyRulePriority(rId, prio)) {
            std::cout << "{\"status\": \"error\", \"message\": \"Rule ID not found\"}\n";
            return 1;
        }
        if (!saveRules()) return jsonError(err);
        std::cout << "{\"status\": \"success\", \"ruleId\": " << rId << ", \"priority\": " << prio << "}\n";
        return 0;
    }

    if (cmd == "--json-delete-rule") {
        if (argc < 3) {
            std::cout << "{\"status\": \"error\", \"message\": \"Usage: --json-delete-rule <id>\"}\n";
            return 1;
        }
        int rId = std::stoi(argv[2]);
        if (!ruleManager.removeRule(rId)) {
            std::cout << "{\"status\": \"error\", \"message\": \"Rule ID not found\"}\n";
            return 1;
        }
        if (!saveRules()) return jsonError(err);
        std::cout << "{\"status\": \"success\", \"ruleId\": " << rId << "}\n";
        return 0;
    }

    if (cmd == "--json-add-rule" || cmd == "--json-edit-rule") {
        if (argc < 7 || (std::string(argv[6]) != "--conditions" && argc < 10)) {
            return jsonError("Expected ID, priority, action, name and rule conditions");
        }
        try {
            const int id = std::stoi(argv[2]);
            const int priority = std::stoi(argv[3]);
            const std::string name = argv[5];
            if (name.find_first_of("\"\r\n") != std::string::npos) {
                return jsonError("Rule names must fit on one line and cannot contain double quotes");
            }
            const bool editing = cmd == "--json-edit-rule";
            const FirewallRule* existing = ruleManager.findRuleById(id);
            if (editing && !existing) return jsonError("Rule ID not found");
            if (!editing && existing) return jsonError("Rule ID already in use");

            FirewallRule rule(id, priority, !editing || existing->isEnabled(), name, parseAction(argv[4]));
            addRuleConditions(rule, argc, argv);
            if (rule.getConditionCount() == 0) return jsonError("Add at least one condition");

            if (editing) ruleManager.updateRule(std::move(rule));
            else ruleManager.addRule(std::move(rule));
            if (!saveRules()) return jsonError(err);
            std::cout << "{\"status\": \"success\", \"ruleId\": " << id << "}\n";
            return 0;
        } catch (const std::exception& e) {
            return jsonError(e.what());
        }
    }

    std::cout << "{\"status\": \"error\", \"message\": \"Unknown JSON command\"}\n";
    return 1;
}

int main(int argc, char* argv[]) {
    if (argc > 1) {
        return handleJsonCli(argc, argv);
    }

    RuleManager ruleManager;
    FirewallEngine engine(ruleManager);
    SimulationRunner runner(engine);

    // Load initial sample rules
    std::string err;
    if (ConfigurationManager::loadConfiguration("rules/sample_rules.conf", ruleManager, err)) {
        std::cout << "[Firewall Initialization] Successfully loaded 'rules/sample_rules.conf' ("
                  << ruleManager.size() << " policies active).\n";
    } else {
        std::cout << "[Firewall Initialization] No default configuration loaded: " << err << "\n";
    }

    int choice = 0;
    while (true) {
        displayMenu();
        if (!(std::cin >> choice)) {
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "Invalid input. Please enter a number between 1 and 12.\n";
            continue;
        }

        if (choice == 12) {
            std::cout << "\nExiting Firewall Rule Engine. Security logs saved to 'firewall_audit.log'. Goodbye!\n";
            break;
        }

        switch (choice) {
            case 1:
                printRulesTable(ruleManager, engine.getDefaultPolicy());
                break;

            case 2: {
                std::cout << "\n--- Add New Security Rule ---\n";
                int id, priority;
                std::string name, actionStr;
                std::cout << " Rule ID (unique int): ";
                std::cin >> id;
                std::cout << " Priority (int, lower executes first): ";
                std::cin >> priority;
                std::cout << " Action (ALLOW, BLOCK, REJECT, LOG): ";
                std::cin >> actionStr;
                std::cin.ignore();
                std::cout << " Rule Name (description): ";
                std::getline(std::cin, name);

                ActionType act = ActionType::BLOCK;
                if (actionStr == "ALLOW") act = ActionType::ALLOW;
                else if (actionStr == "REJECT") act = ActionType::REJECT;
                else if (actionStr == "LOG") act = ActionType::LOG;

                FirewallRule newRule(id, priority, true, name, act);

                std::cout << " Add Protocol Condition? (1=Yes, 0=No): ";
                int addProto; std::cin >> addProto;
                if (addProto) {
                    std::cout << " Protocol (TCP, UDP, ICMP, ANY): ";
                    std::string pStr; std::cin >> pStr;
                    ProtocolMatch pm = ProtocolMatch::ANY;
                    if (pStr == "TCP") pm = ProtocolMatch::TCP;
                    else if (pStr == "UDP") pm = ProtocolMatch::UDP;
                    else if (pStr == "ICMP") pm = ProtocolMatch::ICMP;
                    newRule.addCondition(std::make_unique<ProtocolCondition>(pm));
                }

                std::cout << " Add Destination Port Condition? (1=Yes, 0=No): ";
                int addPort; std::cin >> addPort;
                if (addPort) {
                    std::cout << " Destination Port (e.g. 443): ";
                    uint16_t port; std::cin >> port;
                    newRule.addCondition(std::make_unique<PortCondition>(port, PortField::DESTINATION));
                }

                std::cout << " Add Source IP / Subnet Condition? (1=Yes, 0=No): ";
                int addIP; std::cin >> addIP;
                if (addIP) {
                    std::cout << " Source IP/CIDR (e.g. 192.168.1.0/24): ";
                    std::string ipStr; std::cin >> ipStr;
                    try {
                        newRule.addCondition(std::make_unique<IPCondition>(ipStr, IPField::SOURCE));
                    } catch (const std::exception& e) {
                        std::cerr << "Invalid IP condition: " << e.what() << "\n";
                    }
                }

                if (ruleManager.addRule(std::move(newRule))) {
                    std::cout << "SUCCESS: Rule #" << id << " added and rules re-sorted by priority!\n";
                }
                break;
            }

            case 3: {
                std::cout << "\n Enter Rule ID to modify priority: ";
                int rId, newPri;
                std::cin >> rId;
                std::cout << " Enter New Priority (lower executes first): ";
                std::cin >> newPri;
                if (ruleManager.modifyRulePriority(rId, newPri)) {
                    std::cout << "SUCCESS: Rule #" << rId << " priority updated to " << newPri << " and re-sorted.\n";
                } else {
                    std::cout << "ERROR: Rule ID #" << rId << " not found.\n";
                }
                break;
            }

            case 4: {
                std::cout << "\n Enter Rule ID to toggle enabled/disabled: ";
                int rId; std::cin >> rId;
                FirewallRule* r = ruleManager.findRuleById(rId);
                if (r) {
                    bool newState = !r->isEnabled();
                    ruleManager.setRuleEnabled(rId, newState);
                    std::cout << "SUCCESS: Rule #" << rId << " is now " << (newState ? "ENABLED" : "DISABLED") << ".\n";
                } else {
                    std::cout << "ERROR: Rule ID #" << rId << " not found.\n";
                }
                break;
            }

            case 5: {
                std::cout << "\n Enter Rule ID to delete: ";
                int rId; std::cin >> rId;
                if (ruleManager.removeRule(rId)) {
                    std::cout << "SUCCESS: Rule #" << rId << " deleted.\n";
                } else {
                    std::cout << "ERROR: Rule ID #" << rId << " not found.\n";
                }
                break;
            }

            case 6:
                handleManualPacket(engine);
                break;

            case 7: {
                std::cout << "\nSelect Demonstration Scenario:\n";
                std::cout << " 1. Scenario A: Basic Web Filtering (HTTPS Allowed, Default Deny)\n";
                std::cout << " 2. Scenario B: Port Filtering (DNS Allowed, Telnet Rejected)\n";
                std::cout << " 3. Scenario C: Rule Priority & Overlapping Policies\n";
                std::cout << " 4. Scenario D: Subnet Filtering (CIDR /16 and /24)\n";
                std::cout << " 5. Scenario E: Non-Terminal Audit Logging Flow\n";
                std::cout << " 6. Scenario F: Configuration Persistence & Rollback\n";
                std::cout << " 7. Scenario G: High-Volume Batch Benchmark (50,000 packets)\n";
                std::cout << " 8. Run All Scenarios Consecutively\n";
                std::cout << " Choice (1-8): ";
                int sc; std::cin >> sc;
                if (sc == 1) runner.runScenarioA_BasicFiltering();
                else if (sc == 2) runner.runScenarioB_PortFiltering();
                else if (sc == 3) runner.runScenarioC_RulePriority();
                else if (sc == 4) runner.runScenarioD_SubnetFiltering();
                else if (sc == 5) runner.runScenarioE_AuditLogging();
                else if (sc == 6) runner.runScenarioF_ConfigurationPersistence();
                else if (sc == 7) runner.runScenarioG_BatchBenchmark(50000);
                else if (sc == 8) {
                    runner.runScenarioA_BasicFiltering();
                    runner.runScenarioB_PortFiltering();
                    runner.runScenarioC_RulePriority();
                    runner.runScenarioD_SubnetFiltering();
                    runner.runScenarioE_AuditLogging();
                    runner.runScenarioF_ConfigurationPersistence();
                    runner.runScenarioG_BatchBenchmark(50000);
                }
                break;
            }

            case 8:
                engine.getStatistics().printSummary();
                break;

            case 9: {
                std::cout << "\n Enter configuration file path (default: 'rules/sample_rules.conf'): ";
                std::string path;
                std::cin >> path;
                if (path.empty() || path == "default") path = "rules/sample_rules.conf";
                std::string loadErr;
                if (ConfigurationManager::loadConfiguration(path, ruleManager, loadErr)) {
                    std::cout << "SUCCESS: Configuration loaded successfully! (" << ruleManager.size() << " rules active).\n";
                } else {
                    std::cout << "FAILED: Transactional load aborted. " << loadErr << "\n";
                    std::cout << "Existing rules remain active and untouched.\n";
                }
                break;
            }

            case 10: {
                std::cout << "\n Enter destination configuration file path (e.g. 'rules/exported_rules.conf'): ";
                std::string path;
                std::cin >> path;
                std::string saveErr;
                if (ConfigurationManager::saveConfiguration(path, ruleManager, saveErr)) {
                    std::cout << "SUCCESS: Configuration saved to '" << path << "' (" << ruleManager.size() << " rules exported).\n";
                } else {
                    std::cout << "FAILED: " << saveErr << "\n";
                }
                break;
            }

            case 11:
                std::cout << "\n[Running Unit Test Suite in-process]\n";
                // Trigger test runner
                runner.runScenarioC_RulePriority();
                runner.runScenarioF_ConfigurationPersistence();
                break;

            default:
                std::cout << "Invalid choice. Please select from 1 to 12.\n";
                break;
        }
    }

    return 0;
}
