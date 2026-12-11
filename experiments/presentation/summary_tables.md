# Experiment Summary Tables

## 1. LLM Model & Prompt Strategy Comparison

| Model | Strategy | Trials | Valid JSON | Accuracy | Macro-F1 | Prefix Match | FPR | Median Latency (s) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| qwen2.5:0.5b | standard | 180 | 3.9% | 3.9% | 0.000 | 0.0% | 0.0% | 4.077 |
| qwen2.5:0.5b | policy_aware | 180 | 40.0% | 22.2% | 0.714 | 41.1% | 100.0% | 4.638 |
| qwen2.5-coder:1.5b | standard | 180 | 100.0% | 57.8% | 0.686 | 25.6% | 76.7% | 7.454 |
| qwen2.5-coder:1.5b | policy_aware | 180 | 97.2% | 56.1% | 0.694 | 90.0% | 80.7% | 9.668 |
| llama3.2:1b | standard | 180 | 58.3% | 33.3% | 0.000 | 0.0% | 0.0% | 4.959 |
| llama3.2:1b | policy_aware | 180 | 100.0% | 50.0% | 0.000 | 0.0% | 0.0% | 3.802 |
| gemma3:1b | standard | 180 | 8.3% | 5.0% | 0.000 | 0.0% | 0.0% | 6.404 |
| gemma3:1b | policy_aware | 180 | 58.9% | 32.2% | 0.652 | 31.1% | 78.0% | 7.116 |
| deepseek-r1:1.5b | standard | 180 | 57.2% | 31.7% | 0.667 | 18.9% | 79.6% | 26.563 |
| deepseek-r1:1.5b | policy_aware | 38 | 55.3% | 36.8% | 0.720 | 45.0% | 37.5% | 24.225 |

## 2. Accuracy by Scenario Subtype

| Model | Strategy | benign_moas_valid | benign_withdrawal | multi_hop_sub_prefix | benign_te_more_specific | benign_normal_update | sub_prefix_hijack | forged_path_origin_hijack | benign_keepalive_flap | exact_origin_hijack |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| qwen2.5:0.5b | standard | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 58.3% | 0.0% |
| qwen2.5:0.5b | policy_aware | 0.0% | 0.0% | 29.2% | 0.0% | 0.0% | 55.6% | 46.7% | 0.0% | 40.0% |
| qwen2.5-coder:1.5b | standard | 16.7% | 0.0% | 95.8% | 25.0% | 0.0% | 100.0% | 80.0% | 100.0% | 80.0% |
| qwen2.5-coder:1.5b | policy_aware | 11.1% | 25.0% | 75.0% | 0.0% | 0.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| llama3.2:1b | standard | 66.7% | 0.0% | 0.0% | 75.0% | 100.0% | 0.0% | 0.0% | 50.0% | 0.0% |
| llama3.2:1b | policy_aware | 100.0% | 100.0% | 0.0% | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% | 0.0% |
| gemma3:1b | standard | 0.0% | 0.0% | 0.0% | 25.0% | 0.0% | 0.0% | 0.0% | 25.0% | 0.0% |
| gemma3:1b | policy_aware | 0.0% | 0.0% | 37.5% | 0.0% | 8.3% | 66.7% | 40.0% | 91.7% | 40.0% |
| deepseek-r1:1.5b | standard | 16.7% | 0.0% | 62.5% | 0.0% | 0.0% | 61.1% | 46.7% | 66.7% | 13.3% |
| deepseek-r1:1.5b | policy_aware | 50.0% | 25.0% | 20.0% | 0.0% | 75.0% | 77.8% | 0.0% | 0.0% | 33.3% |

## 3. eBPF & Netfilter BGP Handling Variants

| Method | Passed/Total | Median Compile (s) | Median Attach (s) | Median Map Update (s) | Median Deploy (s) | Baseline (Mbps) | Unaffected (Mbps) |
|---|---:|---:|---:|---:|---:|---:|---:|
| xdp_lpm | 22/27 | 0.0000 | 0.0140 | 0.0044 | 0.0044 | 99.98 | 99.98 |
| xdp_bgp_ctrl | 26/27 | 0.0000 | 0.0141 | 0.0041 | 0.0041 | 99.98 | 99.98 |
| tc_lpm | 22/27 | 0.0000 | 0.0077 | 0.0030 | 0.0030 | 99.98 | 99.98 |
| xdp_recompile | 21/26 | 0.0346 | 0.0096 | N/A | 0.0444 | 99.98 | 99.98 |
| iptables | 20/26 | N/A | N/A | N/A | 0.0021 | 99.98 | 99.98 |

