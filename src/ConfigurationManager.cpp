#include "ConfigurationManager.hpp"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iostream>

using namespace std;

std::string ConfigurationManager::trim(const std::string& s) {
    auto start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    auto end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

std::vector<std::string> ConfigurationManager::splitTokens(const std::string& line) {
    std::vector<std::string> tokens;
    std::istringstream iss(line);
    std::string token;
    while (iss >> token) {
        tokens.push_back(token);
    }
    return tokens;
}

std::string ConfigurationManager::extractQuotedString(const std::string& line) {
    auto firstQuote = line.find('\"');
    if (firstQuote == std::string::npos) return "";
    auto secondQuote = line.find('\"', firstQuote + 1);
    if (secondQuote == std::string::npos) return "";
    return line.substr(firstQuote + 1, secondQuote - firstQuote - 1);
}

std::unique_ptr<RuleCondition> ConfigurationManager::parseCondition(const std::string& specification) {
    const auto tokens = splitTokens(specification);
    if (tokens.size() == 3 && (tokens[1] == "SRC" || tokens[1] == "DST")) {
        const bool source = tokens[1] == "SRC";
        if (tokens[0] == "IP") {
            return std::make_unique<IPCondition>(tokens[2], source ? IPField::SOURCE : IPField::DESTINATION);
        }
        if (tokens[0] == "PORT") {
            const auto field = source ? PortField::SOURCE : PortField::DESTINATION;
            const auto parsePort = [](const std::string& value) {
                size_t consumed = 0;
                int port = std::stoi(value, &consumed);
                if (consumed != value.size() || port < 0 || port > 65535) {
                    throw std::invalid_argument("Ports must be integers from 0 through 65535");
                }
                return static_cast<uint16_t>(port);
            };
            const auto dash = tokens[2].find('-');
            if (dash == std::string::npos) {
                return std::make_unique<PortCondition>(parsePort(tokens[2]), field);
            }
            return std::make_unique<PortCondition>(parsePort(tokens[2].substr(0, dash)),
                                                   parsePort(tokens[2].substr(dash + 1)), field);
        }
    }
    if (tokens.size() == 2) {
        const auto& value = tokens[1];
        if (tokens[0] == "PROTO") {
            if (value == "TCP") return std::make_unique<ProtocolCondition>(ProtocolMatch::TCP);
            if (value == "UDP") return std::make_unique<ProtocolCondition>(ProtocolMatch::UDP);
            if (value == "ICMP") return std::make_unique<ProtocolCondition>(ProtocolMatch::ICMP);
            if (value == "ANY") return std::make_unique<ProtocolCondition>(ProtocolMatch::ANY);
        }
        if (tokens[0] == "DIR") {
            if (value == "INBOUND") return std::make_unique<DirectionCondition>(DirectionMatch::INBOUND);
            if (value == "OUTBOUND") return std::make_unique<DirectionCondition>(DirectionMatch::OUTBOUND);
            if (value == "ANY") return std::make_unique<DirectionCondition>(DirectionMatch::ANY);
        }
    }
    throw std::invalid_argument("Invalid condition: " + specification);
}

std::string ConfigurationManager::describeCondition(const RuleCondition& condition) {
    if (const auto* ip = dynamic_cast<const IPCondition*>(&condition)) {
        return std::string(ip->getTargetField() == IPField::SOURCE ? "IP SRC " : "IP DST ")
               + Packet::ipToString(ip->getNetworkIP()) + "/" + std::to_string(ip->getPrefix());
    }
    if (const auto* port = dynamic_cast<const PortCondition*>(&condition)) {
        std::string result = port->getTargetField() == PortField::SOURCE ? "PORT SRC " : "PORT DST ";
        result += std::to_string(port->getMinPort());
        if (port->getMinPort() != port->getMaxPort()) {
            result += "-" + std::to_string(port->getMaxPort());
        }
        return result;
    }
    if (const auto* protocol = dynamic_cast<const ProtocolCondition*>(&condition)) {
        switch (protocol->getProtocolMatch()) {
            case ProtocolMatch::TCP: return "PROTO TCP";
            case ProtocolMatch::UDP: return "PROTO UDP";
            case ProtocolMatch::ICMP: return "PROTO ICMP";
            case ProtocolMatch::ANY: return "PROTO ANY";
        }
    }
    if (const auto* direction = dynamic_cast<const DirectionCondition*>(&condition)) {
        switch (direction->getDirectionMatch()) {
            case DirectionMatch::INBOUND: return "DIR INBOUND";
            case DirectionMatch::OUTBOUND: return "DIR OUTBOUND";
            case DirectionMatch::ANY: return "DIR ANY";
        }
    }
    return "";
}

bool ConfigurationManager::loadConfiguration(const std::string& filePath,
                                             RuleManager& targetManager,
                                             std::string& errorMessage) {
    std::ifstream file(filePath);
    if (!file.is_open()) {
        errorMessage = "Unable to open configuration file: '" + filePath + "'";
        return false;
    }

    std::vector<FirewallRule> tempRules;
    std::string line;
    int lineNum = 0;

    bool insideRule = false;
    int currentId = 0;
    int currentPriority = 100;
    bool currentEnabled = true;
    ActionType currentAction = ActionType::BLOCK;
    std::string currentName;
    std::vector<std::unique_ptr<RuleCondition>> currentConditions;

    while (std::getline(file, line)) {
        lineNum++;
        std::string trimmed = trim(line);

        if (trimmed.empty() || trimmed[0] == '#') {
            continue; // Skip comments and empty lines
        }

        std::vector<std::string> tokens = splitTokens(trimmed);

        if (tokens[0] == "RULE") {
            if (insideRule) {
                errorMessage = "Syntax Error at line " + std::to_string(lineNum) + ": Nested RULE block without END_RULE";
                return false;
            }

            if (tokens.size() < 5) {
                errorMessage = "Syntax Error at line " + std::to_string(lineNum) + ": Insufficient RULE header tokens";
                return false;
            }

            try {
                currentId = std::stoi(tokens[1]);
                currentPriority = std::stoi(tokens[2]);
                currentEnabled = (tokens[3] == "1" || tokens[3] == "true");

                std::string act = tokens[4];
                if (act == "ALLOW") currentAction = ActionType::ALLOW;
                else if (act == "BLOCK") currentAction = ActionType::BLOCK;
                else if (act == "REJECT") currentAction = ActionType::REJECT;
                else if (act == "LOG") currentAction = ActionType::LOG;
                else {
                    errorMessage = "Syntax Error at line " + std::to_string(lineNum) + ": Unknown Action '" + act + "'";
                    return false;
                }

                currentName = extractQuotedString(trimmed);
                if (currentName.empty() && tokens.size() > 5) {
                    currentName = tokens[5];
                }

                // Check duplicate ID in temp batch
                for (const auto& r : tempRules) {
                    if (r.getId() == currentId) {
                        errorMessage = "Duplicate Rule ID Error at line " + std::to_string(lineNum) + ": ID " + std::to_string(currentId) + " already exists";
                        return false;
                    }
                }

                currentConditions.clear();
                insideRule = true;
            } catch (const std::exception& e) {
                errorMessage = "Data Conversion Error at line " + std::to_string(lineNum) + ": " + e.what();
                return false;
            }
        } else if (tokens[0] == "COND") {
            if (!insideRule) {
                errorMessage = "Syntax Error at line " + std::to_string(lineNum) + ": COND placed outside RULE block";
                return false;
            }

            try {
                const auto comment = trimmed.find('#', 4);
                currentConditions.push_back(parseCondition(trimmed.substr(4, comment - 4)));
            } catch (const std::exception& e) {
                errorMessage = "Condition Validation Error at line " + std::to_string(lineNum) + ": " + e.what();
                return false;
            }
        } else if (tokens[0] == "END_RULE") {
            if (!insideRule) {
                errorMessage = "Syntax Error at line " + std::to_string(lineNum) + ": Unexpected END_RULE without matching RULE";
                return false;
            }

            if (currentConditions.empty()) {
                errorMessage = "Validation Error at line " + std::to_string(lineNum) + ": Rule #" + std::to_string(currentId) + " has zero conditions (Empty rules prohibited)";
                return false;
            }

            FirewallRule rule(currentId, currentPriority, currentEnabled, currentName, currentAction);
            for (auto& c : currentConditions) {
                rule.addCondition(std::move(c));
            }
            tempRules.push_back(std::move(rule));
            insideRule = false;
        } else {
            errorMessage = "Syntax Error at line " + std::to_string(lineNum) + ": Unknown directive '" + tokens[0] + "'";
            return false;
        }
    }

    if (insideRule) {
        errorMessage = "Syntax Error: Incomplete RULE block at end-of-file (missing END_RULE)";
        return false;
    }

    // Atomic replacement upon complete validation success
    targetManager.replaceAll(std::move(tempRules));
    return true;
}

bool ConfigurationManager::saveConfiguration(const std::string& filePath,
                                             const RuleManager& sourceManager,
                                             std::string& errorMessage) {
    std::ostringstream file;
    file << "# ========================================================\n";
    file << "# Firewall Rule Policy Configuration Export\n";
    file << "# Generated by Firewall Rule Engine (C++17)\n";
    file << "# ========================================================\n\n";

    for (const auto& r : sourceManager.getRules()) {
        file << "RULE " << r.getId() << " " << r.getPriority() << " "
             << (r.isEnabled() ? "1" : "0") << " " << r.getActionString() << " \""
             << r.getName() << "\"\n";

        for (const auto& condition : r.getConditions()) {
            const auto specification = describeCondition(*condition);
            if (specification.empty()) {
                errorMessage = "Cannot save an unknown condition type";
                return false;
            }
            file << "  COND " << specification << "\n";
        }

        file << "END_RULE\n\n";
    }

    const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto pendingPath = filePath + "." + std::to_string(nonce) + ".tmp";
    std::ofstream pending(pendingPath);
    pending << file.str();
    pending.close();
    if (!pending) {
        errorMessage = "Unable to write configuration: '" + filePath + "'";
        std::error_code ignored;
        std::filesystem::remove(pendingPath, ignored);
        return false;
    }

    std::error_code error;
    std::filesystem::rename(pendingPath, filePath, error);
    if (error) {
        errorMessage = "Unable to replace configuration: " + error.message();
        std::error_code ignored;
        std::filesystem::remove(pendingPath, ignored);
        return false;
    }
    return true;
}
