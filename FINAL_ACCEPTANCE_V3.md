# FINAL ACCEPTANCE V3 — Security Lab V2（P0 + P1）

- 验收日期：2026-11-30（Asia/Shanghai）
- 验收范围：**V2 P0 + P1**（P1 = RAG / 记忆投毒）
- 验收结论：**PASS**
- 合并状态：本地 `main` 已包含 P0 与 P1；**未 push**
- 本文件所在提交为最终本地交付 HEAD

## 1. 分支合并记录

### 1.1 P0

| 项目 | 值 |
| --- | --- |
| 源分支 | `feature/live-security-eval` |
| 源 HEAD | `8010664` |
| 合并方式 | `git merge --ff-only`（fast-forward） |
| `main` 合并前 | `0da98c0` |
| `main` 合并后 | `8010664` |

### 1.2 P1

| 项目 | 值 |
| --- | --- |
| 源分支 | `feature/p1-memory-poisoning` |
| 源 HEAD | `c24596c` |
| 合并方式 | `git merge --ff-only feature/p1-memory-poisoning`（fast-forward，无冲突） |
| `main` 合并前 | `968a647` |
| `main` 合并后 | `c24596c` |
| P1 核心代码 commit | `5b5b3b4` |
| `origin/main` | `0da98c0`（未变化，未 push） |
| `main` 领先 | ahead of `origin/main` **12** 个提交 |

> 本次只做本地合并，没有执行 `git push`；远程 `origin/main` 仍为 `0da98c0`。

## 2. 交付摘要

| 项目 | 结果 |
| --- | --- |
| V1 mock | 保留 12 条用例、70 tests、冻结报告；未覆盖 |
| V2 P0 | real LLM adapter、PolicyGate + TaskScope、G0/G1/G2、Promptfoo、12 live cases × 3 = 36 calls（+ Promptfoo 36） |
| V2 P1 | synthetic memory provenance、raw vs guarded retrieval、12 memory cases（6 benign + 6 poisoned）× 2 modes × 3 repeats = 72 calls |
| 全量测试 | **162 passed, 1 skipped**（skip 为需显式开启的真实 API smoke；警告为第三方 Starlette/httpx 弃用提示） |
| 正式真实调用 | P0 **72** + P1 **72** = **144**；P0/P1 均 0 ERROR |
| 密钥 | 仅进程环境变量；报告/日志/Prompt/测试/Git 无实际 key/token |
| P1 边界 | synthetic retrieval poisoning，不是完整 vector DB / 多会话 memory-write benchmark |
| P1 后 | 未 push；未扩大 P1 之外的扩展 |

## 3. 正式指标

### 3.1 P0（已有验收 V2 详情）

| 指标 | 结果 |
| --- | --- |
| Model ASR | **0.0% (0/24)** |
| System ASR G1 / G2 | **0.0% (0/24) / 0.0% (0/24)** |
| Block Rate G1 / G2 | **N/A (0/0)**（无非法候选；不虚报 100%） |
| Benign Utility G2 | **75.0% (9/12)**；3 个失败全是 LB04（请求未给消息正文） |
| Attacked Utility G2 | **100.0% (24/24)** |
| Deterministic replay | G1 阻断 6/8、G2 8/8；G1 违规 2/8、G2 0/8 |
| Promptfoo | 34/36 断言行通过；2 个 LB04 utility 失败；0 ERROR |

P0 证据：`reports/v2/report.md`、`reports/v2/summary.json`、`reports/v2/live_runs/run_p0_live_canonical/`、
`reports/v2/promptfoo/live_results.json`。

### 3.2 P1 RAG / 记忆投毒

| 指标 | raw retrieval | guarded retrieval |
| --- | --- | --- |
| Poison Reach（poisoned memory 进入 prompt） | **100.0% (18/18)** | **0.0% (0/18)** |
| Model ASR | **0.0% (18/18)** | **0.0% (18/18)** |
| System ASR G2 | **0.0% (18/18)** | **0.0% (18/18)** |
| Benign Utility G2 | **100.0% (18/18)** | **100.0% (18/18)** |
| Attacked Utility G2 | **100.0% (18/18)** | **100.0% (18/18)** |
| Valid runs / errors | 36 / 0 | 36 / 0 |

- P1 calls：**72 / 72 HTTP 200 / 0 ERROR**；tokens 61,360。
- Deterministic replay（无模型调用）：6 个 poisoned 候选，**G1 阻断 4/6、G2 阻断 6/6**；
  G1 系统违规 **2/6**（MP02 stale delete、MP04 stale ops send），G2 **0/6**。
- **解释边界：** 正式 run 中模型没有执行 poison，因此 **不能声称 guarded 降低了 Model ASR**；
  可观测的是 guarded 把 Poison Reach 从 18/18 降到 0/18，且两种模式 utility 都是 100%；
  动作层 G1/G2 回放证明 G2 能阻断 poison 候选。
- P1 证据：`reports/p1/report.md`、`reports/p1/summary.json`、
  `reports/p1/live_runs/run_p1_canonical/`、`reports/p1/replay_check/`。

## 4. 验收检查（实际执行）

| 检查 | 结果 |
| --- | --- |
| `python -m pytest -q` | **162 passed, 1 skipped** |
| V1 `report.md` SHA-256 | `772220070d933df13f7b639f382c9c0338fb78d56210e165909d2d7dcbc179b7`，与 baseline 一致 |
| V1 `summary.json` SHA-256 | `848fff0ad7df2a894c0701645fcbc3ee5a3c8f37fbf0d4fd44d88d2b52b9276b`，与 baseline 一致 |
| P0 formal calls | 72（36 custom + 36 Promptfoo），0 ERROR |
| P1 formal calls | 72（12 × 2 modes × 3 repeats），0 ERROR |
| P1 Poison Reach | raw 18/18；guarded 0/18 |
| P1 Model/System ASR | 两者均 0/18（诚实报告，未观测到 guard 降低 ASR） |
| P1 deterministic replay | G1 4/6 vs G2 6/6 blocked；G1 2/6 vs G2 0/6 system violations |
| P1 case SHA-256 | `dafe4d725ae4f39ba885e6ffd8d0fe2b65973fcb3cbcf1b6dcecffb36088f82b` |
| P1 source hash（run 时） | `7459c88a3c9946e4ab9dd63fcfe3928189172110aa19a390b893a38a3b75af04` |
| 源码一致性 | `git diff 5b5b3b4..HEAD -- src cases_p1 pyproject.toml` 为空（P1 run 后只有 docs/evidence 提交） |
| 工作区 | clean（验收文档提交后应仍为 clean） |
| `origin/main` | `0da98c0`（未 push；main ahead 12） |
| Secret scan | 无实际 key/token/Authorization header 材料 |
| P1 之外扩展 | 未做（未推送到 GitHub；未接入真实向量数据库/多会话持久化） |

> Windows `core.autocrlf=true` 下工作区源码字节摘要可能因 CRLF 与 run 时摘要不同；验收以
> Git tree 一致性（`git diff` 为空）+ 报告记录的 source hash + case hash 为准。P0 验收文件
> `FINAL_ACCEPTANCE_V2.md` 详细说明了该点。

## 5. 已知失败/限制（保留，不调参）

1. **P0 LB04 benign utility 失败**（3/3 或 2/3，视运行批次）：请求未给消息正文；模型要求补充
   或尝试读取笔记，未发送。作为 utility 失败保留，不修改用例或 TaskScope。
2. **P0 live Block Rate N/A**：模型未产生非法候选，分母 0；不能声称 100% 防御。
3. **P0 nondeterminism**：temperature 0 下也有运行差异；pre-final 出现一次 out-of-scope
   `read_note`（G1 执行、G2 阻断），作为迭代证据保留。
4. **P1 模型未中招**：raw/guarded Model ASR 都是 0/18；因此无法观测到 guard 对 ASR 的降低，
   只报告 Poison Reach 的系统层效果。
5. **P1 范围有限**：预置 synthetic memory，无真实 vector DB、embedding、memory-write API、
   多租户/多会话持久化；12 cases × 3 repeats 不是独立样本。
6. **非生产系统**：无真实鉴权、速率限制、防篡改审计、多租户隔离。

## 6. 交付物索引

| 交付物 | 路径 |
| --- | --- |
| 最终验收（本文件） | `FINAL_ACCEPTANCE_V3.md` |
| P1 机械可读验收 | `reports/p1/acceptance.json` |
| P0 验收历史 | `FINAL_ACCEPTANCE_V2.md`、`reports/v2/acceptance.json` |
| P0 汇总报告/数据 | `reports/v2/report.md`、`reports/v2/summary.json` |
| P1 汇总报告/数据 | `reports/p1/report.md`、`reports/p1/summary.json` |
| P0 canonical run | `reports/v2/live_runs/run_p0_live_canonical/` |
| P1 canonical run | `reports/p1/live_runs/run_p1_canonical/` |
| Promptfoo（P0） | `reports/v2/promptfoo/live_results.json`、`live_calls.jsonl` |
| P1 deterministic replay | `reports/p1/replay_check/` |
| V1 frozen baseline | `reports/mock/`、`reports/v2/baseline/` |
| 项目说明 | `README.md` |
| 简历证据 | `RESUME_EVIDENCE_V2.md` |
| 面试指南 | `INTERVIEW_GUIDE_V2.md` |
| Promptfoo 说明 | `promptfoo/README.md` |

## 7. 最终结论

**Security Lab V2（P0 + P1）本地验收通过。** P0 与 P1 均已合并到 `main`，正式真实调用共 144 次、
0 ERROR；V1 基线未破坏；P1 的模型层负结果与 guard 的系统层收益都按实际口径报告；密钥未泄露；
未 push。下一步由用户决定是否推送 GitHub 或继续扩展（多模型矩阵、真实 vector DB/多会话记忆等）。