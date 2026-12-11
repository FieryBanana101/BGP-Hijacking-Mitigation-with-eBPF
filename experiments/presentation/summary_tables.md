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

## 4. AS Topology Scaling Results

| AS Count (N) | Method | Passed | Median Convergence (s) | Median Blast Radius (%) | Median Deploy (s) |
|---:|---|---:|---:|---:|---:|
| 3 | xdp_bgp_ctrl | 4 | 0.859 | 100.0 | 0.0038 |
| 4 | iptables | 15 | 0.595 | 100.0 | 0.0021 |
| 4 | tc_lpm | 15 | 0.596 | 100.0 | 0.0029 |
| 4 | xdp_bgp_ctrl | 15 | 0.598 | 100.0 | 0.0039 |
| 4 | xdp_lpm | 15 | 0.600 | 100.0 | 0.0041 |
| 4 | xdp_recompile | 15 | 0.601 | 100.0 | 0.0437 |
| 6 | iptables | 5 | 0.829 | 100.0 | 0.0021 |
| 6 | tc_lpm | 5 | 0.832 | 100.0 | 0.0045 |
| 6 | xdp_bgp_ctrl | 5 | 0.822 | 100.0 | 0.0049 |
| 6 | xdp_lpm | 5 | 0.833 | 100.0 | 0.0045 |
| 6 | xdp_recompile | 5 | 0.837 | 100.0 | 0.0606 |
| 8 | tc_lpm | 1 | 1.057 | 100.0 | 0.0026 |
| 8 | xdp_bgp_ctrl | 1 | 1.026 | 100.0 | 0.0043 |
| 8 | xdp_lpm | 1 | 1.079 | 100.0 | 0.0028 |
| 8 | xdp_recompile | 1 | 1.059 | 100.0 | 0.0398 |
| 12 | tc_lpm | 1 | 1.499 | 100.0 | 0.0030 |
| 12 | xdp_bgp_ctrl | 1 | 1.519 | 100.0 | 0.0049 |
| 12 | xdp_lpm | 1 | 1.536 | 100.0 | 0.0055 |
