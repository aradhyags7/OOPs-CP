#ifndef BENCHMARK_RUNNER_HPP
#define BENCHMARK_RUNNER_HPP

#include "FirewallEngine.hpp"

struct BenchmarkCaseResult {
    std::string label;
    size_t value{0};
    size_t packetCount{0};
    size_t ruleCount{0};
    size_t enabledRules{0};
    std::vector<double> trialSeconds;
    EvaluationWork work;
    Statistics verdicts;
};

std::vector<BenchmarkCaseResult> runBenchmarkStudy(const std::string& study, size_t packetCount,
                                                  size_t trials, const std::string& policyFile);

#endif // BENCHMARK_RUNNER_HPP
