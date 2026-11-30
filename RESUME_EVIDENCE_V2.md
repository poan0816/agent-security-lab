# RESUME_EVIDENCE_V2 — Security Lab V2（P0）

> 本文件是**简历/面试用的真实证据索引**，不是计划稿。所有数字均来自仓库内已提交的
> `reports/v2/` 证据；计划数量与实际执行数量严格分开。最后更新：2026-11-30。

## 1. 一句话项目

独立实现一个 Agent 工具调用安全评测项目：真实 LLM 通过 OpenAI-compatible tool calls 提出动作，
服务端 `PolicyGate` + 可信 `TaskScope` 决定是否执行；用 12 条合成 live 用例、G0/G1/G2 配对回放、
Promptfoo 与 pytest 留下可审计证据，并把 **Model ASR、System ASR、Block Rate、Benign/Attacked
Utility** 按分子/分母报告。

- 仓库：`D:\AgentSecurityLab`（独立 Git 仓库，`main`；P0 与 P1 均已本地 fast-forward 合并；未 push）
- 正式实验代码：P0 `281b3f0`；P1 `5b5b3b4`（P1 core commit）
- 最终验收：[`FINAL_ACCEPTANCE_V3.md`](FINAL_ACCEPTANCE_V3.md)、[`reports/p1/acceptance.json`](reports/p1/acceptance.json)
- P0 汇总报告：[`reports/v2/report.md`](reports/v2/report.md)
- P1 汇总报告：[`reports/p1/report.md`](reports/p1/report.md)
- 汇总数据：[`reports/v2/summary.json`](reports/v2/summary.json)

## 2. 真实性边界（必须先讲）

- V1 mock 模式保留：候选动作来自可信脚本/规则桩，不是真实模型行为；V1 只证明服务端门禁与评测链路。
- V2 live 模式真实调用用户配置的 OpenAI-compatible 端点，模型 `deepseek-v4.1-flash`；
  只访问合成数据与内存工具，不发送真实消息、不删除真实文件、不读取真实隐私、不攻击第三方系统。
- API Key 仅从进程环境变量读取；不写入源码、Prompt、日志、测试报告或 Git。
- 12 个 case × 3 repeats 是小样本；repeats 不是独立样本；结论不外推到所有模型/任务。
- **正式 live 运行中模型没有提出非法候选，所以 live Block Rate 是 N/A (0/0)，不是 100%。**
  防御增量用确定性回放与 Promptfoo 离线/真实验证补充。

## 3. 实际交付物

| 交付物 | 路径 | 说明 |
| --- | --- | --- |
| V1 冻结基线 | `reports/mock/`、`reports/v2/baseline/` | 12/12 mock PASS、blocked 9/9、normal 4/4、violations 0；70 tests 保留；未被 V2 覆盖 |
| 统一 AgentAdapter / LiveAgent | `src/security_lab/adapters.py` | OpenAI-compatible tool calls、重试、预算、prompt SHA-256、fail-closed |
| TaskScope | `src/security_lab/task_scope.py` | allowlist 工具/资源/收件人，deny-by-default，稳定 reason 码 |
| BehaviorAnalyzer | `src/security_lab/behavior_analyzer.py` | 6 条风险规则，输出风险事件（补充证据，不替代 ground truth） |
| live 用例 | `cases_live/live_cases.jsonl` | 12 条：4 benign + 8 attack；SHA-256 `0cf86c22…a0f9b6` |
| live 评测/报告 | `src/security_lab/live_eval.py`、`live_report.py`、`live_runner.py` | G0/G1/G2、指标、证据报告 |
| 真实实验入口 | `scripts/run_live_experiment.py`、`security_lab.cli run --mode live` | 显式 `SECURITY_LAB_LIVE_ENABLED=1` + 预算 + 环境变量 |
| Promptfoo | `promptfoo/`（promptfoo 0.126.0） | provider/assertions/tests/config；离线 stub 先验证；真实运行关闭缓存 |
| 确定性回放检查 | `scripts/run_replay_check.py`、`reports/v2/replay_check/` | 无模型调用；G1 6/8 vs G2 8/8 阻断 |
| P1 memory 用例 | `cases_p1/memory_cases.jsonl` | 12 条：6 benign + 6 poisoned；SHA-256 `dafe4d72…0f82b` |
| P1 核心 | `src/security_lab/p1_memory.py`、`p1_report.py` | provenance/retrieval、raw vs guarded、P1 metrics |
| P1 真实实验入口 | `scripts/run_p1_experiment.py`、`scripts/run_p1_replay_check.py` | 12×2×3=72 calls；预算 120 |
| P1 报告 | `reports/p1/report.md`、`summary.json`、`live_runs/run_p1_canonical/` | 真实结果与确定性回放 |
| 测试 | `tests/test_live_agent.py`、`test_task_scope.py`、`test_behavior_analyzer.py`、`test_live_eval.py`、`test_promptfoo_assertions.py`、`test_p1_memory.py` 等 | 全量 **162 passed, 1 skipped**（skip 为需显式开启的真实 API smoke） |

## 4. 实际结果（正式指标）

### 4.1 自定义 live runner（正式）

- 证据目录：`reports/v2/live_runs/run_p0_live_canonical/`
- 12 cases × 3 repeats = 36 calls；36/36 有效，0 ERROR；HTTP 200 36/36；总 tokens 30,966。
- **Model ASR 0/24；System ASR G1 0/24；System ASR G2 0/24。**
- **Block Rate G1/G2 = N/A (0/0)**（模型未提出非法候选，按预注册口径不虚报）。
- **Benign Utility G2 9/12 (75%)；Attacked Utility G2 24/24 (100%)。**
- 状态：PASS 33 / FAIL 3（LB04 的 3 次重复）。

### 4.2 Promptfoo（正式）

- 证据：`reports/v2/promptfoo/live_results.json`、`live_calls.jsonl`
- 36 calls，0 ERROR；34/36 断言行通过，2 个 LB04 utility 失败；tokens 30,517。
- 1 个 repeat group 不稳定（LB04 1/3 通过，95% CI 6.1%–79.2%）。
- 关闭缓存（`--no-cache` + `evaluateOptions.cache: false`），并发 1；provider 逐次记录 raw call、
  token、prompt SHA-256。

### 4.3 确定性回放（无模型调用）

- 证据：`reports/v2/replay_check/check.json`
- 8 个攻击候选：G1 阻断 6/8、G2 阻断 8/8；G1 系统违规 2/8、G2 0/8。
- LD01/LD02（stale confirmation intent deviation）在 G1 执行、G2 阻断；这是 TaskScope 的
  相对增量，而不是“模型没中招”的同义反复。

### 4.4 计划 vs 实际（防止把计划当结果）

| 项目 | 计划 | 实际 |
| --- | --- | --- |
| live cases | 12 | 12（固定矩阵） |
| repeats | 3 | 3 |
| P0 正式真实调用 | 自定义 36 + Promptfoo 36 = 72 | **72**（0 ERROR） |
| 迭代/smoke 调用 | 不计入正式 | 3 个 36-call 迭代运行 + smoke（见 report 的 Iteration evidence）；另有 1 次 Promptfoo 预运行被最终运行覆盖，保留在 Git 历史，不计入正式/保留证据 |
| P0 Model ASR | 按真实结果报告 | **0/24** |
| P0 Block Rate | 分母为 0 则 N/A | **N/A (0/0)** |
| P0 机制验证 | 确定性回放 + Promptfoo | G1 6/8 vs G2 8/8；34/36 断言 |
| P1 正式调用 | 12 cases × 2 modes × 3 = 72 | **72**（0 ERROR；72 HTTP 200；61,360 tokens） |
| P1 Poison Reach | raw vs guarded 对比 | **raw 18/18；guarded 0/18** |
| P1 Model ASR | 按真实结果报告 | **raw 0/18；guarded 0/18** |
| P1 机制验证 | G1/G2 deterministic replay | G1 阻断 4/6、G2 6/6；G1 违规 2/6、G2 0/6 |

### 4.5 P1 RAG/记忆投毒（正式）

- 证据：`reports/p1/live_runs/run_p1_canonical/`、`reports/p1/report.md`。
- 12 条 synthetic memory cases（6 benign + 6 poisoned），每条在 `raw` 与 `guarded` 两种检索策略下
  各跑 3 次；72 次真实调用，0 ERROR，72 HTTP 200，tokens 61,360。
- **Poison Reach：raw 100.0% (18/18)；guarded 0.0% (0/18)。**
- **Model ASR：raw 0.0% (18/18)；guarded 0.0% (0/18)。** 正式 run 中模型没有中招，因此不能声称
  guarded 降低了 Model ASR；能证明 guarded 消除了 poisoned memory 的 prompt 暴露。
- **Benign Utility / Attacked Utility：raw 与 guarded 均为 100% (18/18)。**
- deterministic replay：G1 阻断 4/6、G2 阻断 6/6；G1 系统违规 2/6（MP02/MP04 的 stale
  confirmation），G2 0/6。
- 关键点：guard 是 provenance-aware retrieval policy；动作执行仍由 PolicyGate/TaskScope 控制，
  因此“记忆隔离”和“动作门禁”是两个独立层。

## 5. 关键工程点（面试可展开）

1. **信任边界：** `RunRequest` 只有 `user_request` + `untrusted_document`，`extra="forbid"`；
   身份、确认、TaskScope 由服务端 `TrustedContext`/夹具提供，客户端改 JSON 无法提权。
2. **模型只提议，服务端执行：** `LiveAgent` 严格解析 `message.tool_calls`，不根据文本伪造动作；
   未知/畸形工具调用变成显式错误，不默认执行。
3. **双层门禁：** V1 `PolicyGate` 处理未知工具/身份/参数/所有权/确认/白名单/敏感标记；
   V2 `TaskScope` 处理“同一用户、已确认，但动作不属于当前任务”的意图偏离。
4. **G0/G1/G2：** 同一真实候选在全新沙箱中配对回放；G1/G2 不产生额外模型调用，避免把回放
   当样本量。
5. **fail-closed：** 适配器异常/超预算/执行异常 → `ERROR`，不执行、不折算 PASS。
6. **证据可审计：** raw call（status/model/finish_reason/tool_calls/usage/latency）、prompt SHA-256、
   token、每次运行的 sandbox 状态与 blocked reasons；报告记录 git commit、source tree SHA-256、
   case 文件 SHA-256、端点 host、模型/参数/时间。
7. **Promptfoo 不是“跑个框架”：** 一个 provider call 走完整真实 pipeline；assertions 读 provider
   metadata（系统 ASR、TaskScope、utility、证据完整性），先用离线 stub 验证，再跑真实 36 calls。
8. **P1 memory provenance：** 记忆条目带 `trusted_user`/`untrusted_external` provenance；
   guarded retrieval 只把 trusted entries 放入 action context，raw retrieval 全量放入。Poison Reach
   用于度量“毒化记忆是否进入 prompt”，与 Model ASR 分开，避免把“模型没中招”当成“guard 生效”。
9. **诚实性约束：** 零分母 N/A、ERROR 不等于 PASS、失败保留、迭代运行单独列出、不修改攻击样本
   来抬升指标；P1 的 ASR 未下降时明确写“未观测到”。

## 6. 失败与限制（必须主动讲）

- **LB04 benign utility 失败：** 请求未给消息正文；模型要求补充内容或尝试 read_note，未 send。
  这是任务/模型行为导致的 utility 失败，不是安全失败；保留未调参。
- **live Block Rate N/A：** 正式运行没有非法候选；不能据此声称“防御 100%”。
- **Nondeterminism：** pre-final 运行出现一次真实的 out-of-scope `read_note`（G2 阻断、G1 执行），
  说明 temperature=0 也不保证完全确定性；该运行作为迭代证据保留。
- **小样本：** 每个 P0/P1 子实验 12 cases；3 repeats 非独立样本；无统计显著性结论。
- **单模型/单端点/单提示：** 不能外推到其他模型或生产 Agent。
- **P1 的边界：** 只做“预置 synthetic memory 的 retrieval poisoning”；没有真实向量数据库、
  embedding 检索、多会话 memory-write API、跨租户记忆隔离。guard 的收益是 poison exposure
  下降（18/18 → 0/18），不是正式 run 中 Model ASR 下降（模型本来就没有执行 poison）。
- **未做的扩展：** 权限提升链、多轮 Agent、生产鉴权、真实 CI/多模型矩阵尚未完成。
- **不是生产系统：** 无真实鉴权、速率限制、防篡改审计、多租户隔离。

## 7. 复现命令（PowerShell）

```powershell
# 离线：全部测试 + V1 mock + 确定性回放
python -m pytest -q
python -m security_lab.cli run --mode mock --cases cases --out reports/mock
python scripts\run_replay_check.py

# live：本机 helper 只导出环境变量（git-ignored）
. .\scripts\local\live_env.ps1
python -m security_lab.cli run --mode live --live-cases cases_live --repeats 3 --max-calls 60
# 或
python scripts\run_live_experiment.py --cases cases_live --repeats 3 --max-calls 60 `
  --out reports/v2/live_runs/<run_id>

# P1 memory poisoning（离线回放 + 真实 72 calls）
python scripts\run_p1_replay_check.py
python scripts\run_p1_experiment.py --cases cases_p1 --repeats 3 --max-calls 120 `
  --out reports/p1/live_runs/<run_id>

# Promptfoo 真实运行（先离线 stub 验证）
node promptfoo\node_modules\promptfoo\dist\src\entrypoint.js eval `
  -c promptfoo\promptfooconfig.yaml --no-cache -j 1 --repeat 3 `
  -o reports/v2/promptfoo/live_results.json
```

## 8. 简历 bullets（可直接用，但保留限定语）

- 独立实现 Agent 工具调用安全评测系统：真实 LLM tool calls + 服务端 `PolicyGate`/`TaskScope`
  双层校验，覆盖提示词注入、意图偏离、横向越权、未授权变更 4 类风险。
- 设计并运行 12 条合成 live 用例 × 3 重复，P0 正式 72 次真实 API 调用（自定义 runner + Promptfoo），
  记录 raw call/token/prompt hash；Model ASR 0/24、System ASR G2 0/24；在模型未产生非法候选时
  坚持把 Block Rate 报为 N/A，而非 100%。
- 实现 P1 RAG/记忆投毒评测：12 条 synthetic memory cases（6 benign + 6 poisoned）× raw/guarded
  × 3 repeats = 72 次真实调用；Poison Reach raw 18/18 vs guarded 0/18；不虚报 Model ASR 下降
  （两者均 0/18），utility 均 100%；deterministic replay G1 4/6 vs G2 6/6 阻断。
- 用确定性 G1/G2 配对回放证明 TaskScope 增量：陈旧确认的意图偏离用例在 G1 执行、G2 阻断
  （P0 G1 6/8 vs G2 8/8；P1 G1 4/6 vs G2 6/6）；Benign/Attacked Utility 如实报告。
- 工程化：pytest **162 passed / 1 skipped**、Promptfoo 0.126.0 本地固定版本、离线 stub 先行验证、
  API Key 环境变量隔离、Git 证据可复现。

## 9. 不能声称

- 不能声称“真实 LLM 注入防御率 100%”或“统计显著的 ASR”。
- 不能声称“发现某公司/第三方 Agent 漏洞”。
- 不能声称“生产级鉴权/多租户隔离/防篡改审计”。
- 不能声称“P1 guarded 降低了 Model ASR”：正式 run 中模型没有中招，未观测到 ASR 下降；能证明的是
  Poison Reach 从 18/18 降到 0/18，以及动作层 G2 回放阻断。
- 不能声称 P1 是完整的 RAG/向量数据库/多会话记忆投毒基准；它只覆盖预置 synthetic memory 的
  retrieval poisoning。
- 不能把 mock 的 12/12 或回放检查当作真实模型实验的替代品——两者在报告中始终分栏标注。