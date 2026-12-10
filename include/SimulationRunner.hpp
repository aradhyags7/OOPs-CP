#ifndef SIMULATION_RUNNER_HPP
#define SIMULATION_RUNNER_HPP

#include "FirewallEngine.hpp"
#include <string>
#include <cstddef>

using namespace std;

struct ScenarioObservation {
    std::string label;
    Packet packet;
    EvaluationResult result;
};

struct ConfigurationTrial {
    bool validLoaded;
    bool invalidRejected;
    size_t rulesBefore;
    size_t rulesAfter;
    std::string diagnostic;
};

class SimulationRunner {
private:
    FirewallEngine& engine;
    std::vector<ScenarioObservation>* observations;

    EvaluationResult evaluate(const Packet& packet, const char* label);

public:
    explicit SimulationRunner(FirewallEngine& eng, std::vector<ScenarioObservation>* observations = nullptr)
        : engine(eng), observations(observations) {}

    void runScenarioA_BasicFiltering();
    void runScenarioB_PortFiltering();
    void runScenarioC_RulePriority();
    void runScenarioD_SubnetFiltering();
    void runScenarioE_AuditLogging();
    ConfigurationTrial runScenarioF_ConfigurationPersistence();
    double runScenarioG_BatchBenchmark(size_t packetCount = 50000);

    static void printHeader(const std::string& title);
    static void printResultRow(const EvaluationResult& res, const Packet& pkt);
};

#endif // SIMULATION_RUNNER_HPP
