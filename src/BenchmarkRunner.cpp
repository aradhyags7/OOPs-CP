#include "BenchmarkRunner.hpp"
#include "ConfigurationManager.hpp"
#include "PacketGenerator.hpp"
#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <utility>

namespace {

struct Fixture {
    RuleManager fixtureRules;
    RuleManager& rules;
    FirewallEngine engine;
    std::vector<Packet> packets;
    BenchmarkCaseResult result;

    Fixture(const std::string& label, size_t value, std::vector<Packet> input, RuleManager* savedPolicy)
        : rules(savedPolicy ? *savedPolicy : fixtureRules), engine(rules, false), packets(std::move(input)) {
        result.label = label;
        result.value = value;
        result.packetCount = packets.size();
        engine.getLogger().setConsoleOutput(false);
    }

};

std::vector<Packet> repeatPacket(Packet packet, size_t count) {
    std::vector<Packet> packets(count, packet);
    for (size_t i = 0; i < count; ++i) packets[i].id = i + 1;
    return packets;
}

void chainPolicy(RuleManager& manager, int rules, int matchPosition) {
    std::vector<FirewallRule> policy;
    policy.reserve(rules);
    for (int priority = 1; priority <= rules; ++priority) {
        if (priority == matchPosition) {
            FirewallRule match(rules, priority, true, "Allow benchmark traffic", ActionType::ALLOW);
            match.addCondition(std::make_unique<ProtocolCondition>(ProtocolMatch::ANY));
            policy.push_back(std::move(match));
        } else {
            const int id = priority < matchPosition ? priority : priority - 1;
            FirewallRule miss(id, priority, true, "Unmatched destination", ActionType::BLOCK);
            miss.addCondition(std::make_unique<IPCondition>("203.0.113.254", IPField::DESTINATION));
            policy.push_back(std::move(miss));
        }
    }
    manager.replaceAll(std::move(policy));
}

void conditionPolicy(RuleManager& manager, size_t conditions) {
    const char* specs[] = {"PROTO TCP", "DIR INBOUND", "PORT DST 443", "IP SRC 10.0.0.0/16"};
    FirewallRule match(1, 1, true, "Allow benchmark HTTPS", ActionType::ALLOW);
    for (size_t i = 0; i < conditions; ++i) {
        match.addCondition(ConfigurationManager::parseCondition(specs[i]));
    }
    manager.addRule(std::move(match));
}

} // namespace

std::vector<BenchmarkCaseResult> runBenchmarkStudy(const std::string& study, size_t packetCount,
                                                  size_t trials, const std::string& policyFile) {
    RuleManager savedPolicy;
    RuleManager* sharedRules = nullptr;
    if (study == "volume" || study == "traffic") {
        std::string error;
        if (!ConfigurationManager::loadConfiguration(policyFile, savedPolicy, error)) {
            throw std::invalid_argument("Could not load firewall rules: " + error);
        }
        sharedRules = &savedPolicy;
    }
    std::vector<std::unique_ptr<Fixture>> cases;
    const auto add = [&](const std::string& label, size_t value, std::vector<Packet> packets) -> Fixture& {
        cases.push_back(std::make_unique<Fixture>(label, value, std::move(packets), sharedRules));
        return *cases.back();
    };

    if (study == "volume") {
        for (size_t count : {packetCount / 5, packetCount / 2, packetCount, packetCount * 2}) {
            add(std::to_string(count), count, PacketGenerator::generateBenchmarkBatch(count));
        }
    } else if (study == "rules") {
        const auto packets = PacketGenerator::generateBenchmarkBatch(packetCount);
        for (int count : {8, 32, 128, 256}) {
            auto& fixture = add(std::to_string(count) + " rules", count, packets);
            chainPolicy(fixture.rules, count, count);
        }
    } else if (study == "position") {
        const auto packets = PacketGenerator::generateBenchmarkBatch(packetCount);
        for (int position : {1, 64, 128}) {
            auto& fixture = add("Position " + std::to_string(position), position, packets);
            chainPolicy(fixture.rules, 128, position);
        }
    } else if (study == "conditions") {
        const auto packets = repeatPacket(PacketGenerator::createHTTPS(
            1, "10.0.1.25", "192.0.2.1", Direction::INBOUND), packetCount);
        for (size_t count = 1; count <= 4; ++count) {
            auto& fixture = add(std::to_string(count) + (count == 1 ? " check" : " checks"), count, packets);
            conditionPolicy(fixture.rules, count);
        }
    } else if (study == "traffic") {
        add("Mixed", 0, PacketGenerator::generateBenchmarkBatch(packetCount));
        const std::pair<const char*, Packet> samples[] = {
            {"HTTPS", PacketGenerator::createHTTPS(1, "10.0.1.25", "192.0.2.1", Direction::INBOUND)},
            {"DNS", PacketGenerator::createDNS(1, "10.0.1.50", "8.8.8.8", Direction::OUTBOUND)},
            {"Telnet", PacketGenerator::createTelnet(1, "192.168.100.5", "10.0.0.1", Direction::INBOUND)},
            {"ICMP", PacketGenerator::createPing(1, "172.16.0.10", "10.0.0.1", Direction::INBOUND)},
        };
        for (const auto& [label, packet] : samples) {
            add(label, 0, repeatPacket(packet, packetCount));
        }
    } else {
        throw std::invalid_argument("Unknown benchmark study: " + study);
    }

    for (const auto& fixture : cases) {
        fixture->result.ruleCount = fixture->rules.size();
        const auto& rules = fixture->rules.getRules();
        fixture->result.enabledRules = std::count_if(rules.begin(), rules.end(),
            [](const FirewallRule& rule) { return rule.isEnabled(); });
        // Warm the engine and prepare its counters before taking any measurements.
        for (size_t i = 0; i < std::min<size_t>(fixture->packets.size(), 2000); ++i) {
            fixture->engine.processPacket(fixture->packets[i]);
        }
    }

    for (size_t trial = 0; trial < trials; ++trial) {
        for (size_t offset = 0; offset < cases.size(); ++offset) {
            auto& fixture = *cases[(trial + offset) % cases.size()];
            fixture.engine.getStatistics().reset();
            const auto start = std::chrono::steady_clock::now();
            for (const auto& packet : fixture.packets) fixture.engine.processPacket(packet);
            const std::chrono::duration<double> time = std::chrono::steady_clock::now() - start;
            fixture.result.trialSeconds.push_back(time.count());
        }
    }

    std::vector<BenchmarkCaseResult> results;
    results.reserve(cases.size());
    for (const auto& fixture : cases) {
        auto& result = fixture->result;
        fixture->engine.getStatistics().reset();
        // Count work on a separate pass so instrumentation never affects plotted times.
        for (const auto& packet : fixture->packets) {
            fixture->engine.processPacket(packet, nullptr, &result.work);
        }
        result.verdicts = fixture->engine.getStatistics();
        results.push_back(std::move(result));
    }
    return results;
}
