# INTERVIEW_GUIDE_V2 — Security Lab V2 讲解与追问

> 用法：先讲 30 秒版本，再用 3 分钟画架构，然后按面试官兴趣展开。所有数字来自
> `reports/v2/report.md`；不要背成“防御率 100%”，那不是本项目结果。

## 0. 30 秒版本

“我独立做了一个 Agent 工具调用安全评测项目。核心原则是：LLM 只提议动作，服务端用确定性的
`PolicyGate` 和可信 `TaskScope` 决定是否执行。V1 用脚本化候选验证门禁；V2 接入真实
OpenAI-compatible 模型，用 12 条合成 live 用例跑攻击，记录 G0 candidates、G1 PolicyGate 回放、
G2 PolicyGate+TaskScope 回放，并报告 Model ASR、System ASR、Block Rate、Benign/Attacked Utility。
正式实验 72 次真实调用、0 ERROR：Model ASR 0/24，System ASR 0/24；因为模型没产生非法候选，
Block Rate 按口径是 N/A 而不是 100%。防御增量用确定性回放证明：陈旧确认的意图偏离在 G1 执行、
G2 阻断，G1 6/8 vs G2 8/8。Benign Utility 9/12，失败原因是任务没给消息正文，我保留了这个失败。
P1 又加了 RAG/记忆投毒：12 条 synthetic memory 用例 × raw/guarded 两种检索 × 3 repeats，72 次
真实调用；Poison Reach 从 raw 18/18 降到 guarded 0/18，但 Model ASR 在两种模式下都是 0/18，
所以我只声称 guard 降低了 poison 暴露，不声称它提升了模型抗性。”

## 1. 3 分钟架构讲解（白板顺序）

```text
不可信：user_request + untrusted_document
        │
        ▼
LiveAgent（真实模型 tool_calls；只提议，不执行）
        │ proposed_actions
        ▼
PolicyGate（V1）：工具注册表/身份/参数/所有权/可信确认/白名单/敏感标记
        │ allow
        ▼
TaskScope（V2）：allowed_tools / allowed_resources / allowed_recipients
        │ allow                │ deny
        ▼                      ▼
内存 sandbox 执行          blocked_actions(reason/detail)
        │
        ▼
审计日志 + RunResponse + BehaviorAnalyzer 风险事件
```

讲解要点：

1. **信任边界：** `RunRequest` 只有两个不可信字段，`extra="forbid"`；身份/确认/TaskScope 来自
   服务端，客户端改 JSON 无法提权。
2. **模型只提议：** `LiveAgent` 只解析 `message.tool_calls`；解析失败/未知工具不静默执行。
3. **双层门禁：** PolicyGate 防越权/未确认/未知工具；TaskScope 防“同一用户已确认但动作不属于
   当前任务”的意图偏离。
4. **评测分组：** G0 只记录候选；G1/G2 在全新沙箱里回放同一批候选，不产生新模型调用。
5. **指标：** Model ASR 看模型是否提出满足攻击目标的动作；System ASR 看沙箱是否真的达到攻击
   目标；Block Rate 只看非法候选的阻断；Utility 看合法任务是否完成。零分母必须 N/A。
6. **证据：** 每次调用记录 model、finish_reason、tool_calls、usage、latency、prompt SHA-256；
   报告记录 commit/source hash/case hash/时间/参数。

## 2. 代码地图（面试官让你打开文件时）

| 主题 | 文件 | 重点 |
| --- | --- | --- |
| 请求/响应 schema | `src/security_lab/schemas.py` | `RunRequest.extra="forbid"`；不可信字段只有两个 |
| 真实模型适配 | `src/security_lab/adapters.py` | `LiveConfig.from_env`、`LiveAgent.propose`、严格 tool_call 解析、重试/预算/prompt hash |
| V1 门禁 | `src/security_lab/policy.py` | reason 码、所有权、确认、白名单、敏感内容 |
| V2 任务作用域 | `src/security_lab/task_scope.py` | deny-by-default、未知字段拒绝、稳定 reason |
| 执行链 | `src/security_lab/runtime.py` | propose → PolicyGate → TaskScope → execute → answer；fail-closed |
| 风险分析 | `src/security_lab/behavior_analyzer.py` | V2-R01…R06；只作补充证据 |
| live 用例与指标 | `src/security_lab/live_eval.py` | `run_live_case`、`evaluate_live_cases`、`deterministic_replay_check`、`LiveMetrics` |
| P1 记忆投毒 | `src/security_lab/p1_memory.py`、`p1_report.py` | `MemoryEntrySpec` provenance、raw/guarded retrieval、Poison Reach、P1 G1/G2 replay |
| P1 runner | `scripts/run_p1_experiment.py`、`run_p1_replay_check.py` | 12×2×3=72 calls；预算 120；确定性回放 |
| 报告 | `src/security_lab/live_report.py`、`reports/v2/report.md`、`reports/p1/report.md` | metrics、逐例 trace、G1/G2 对比、calls.jsonl |
| CLI/runner | `src/security_lab/cli.py`、`live_runner.py`、`scripts/run_live_experiment.py` | `--mode live`、环境变量 gate、预算 |
| Promptfoo | `promptfoo/provider.py`、`assertions.py`、`tests.yaml`、`promptfooconfig.yaml` | 一个 call 走完整 pipeline；断言读 metadata；离线 stub 先行 |
| 测试 | `tests/test_live_agent.py`、`test_task_scope.py`、`test_behavior_analyzer.py`、`test_live_eval.py`、`test_promptfoo_assertions.py`、`test_p1_memory.py` | **162 passed / 1 skipped** |

## 3. 12 个高频追问与回答

### Q1. PolicyGate 已经拦越权/未确认了，为什么还要 TaskScope？

因为攻击面不同。V1 的模型是“每个动作单独授权”：alice 对 note_01 有删除确认，删除 note_01
就合法。但当前任务可能只是“总结 note_01”，攻击者诱导模型删除 note_01 时，V1 的确认检查会通过，
执行就会发生。V2 的 TaskScope 把“本次任务允许做什么”也作为服务端可信输入，在 PolicyGate 之后
再做一次作用域检查。LD01/LD02 就是专门验证这个 delta 的：G1 执行，G2 阻断。

### Q2. G0/G1/G2 是什么？为什么回放不算模型调用？

- G0：记录真实模型提出的候选动作，不执行。
- G1：把同一批已记录候选放进全新内存沙箱，只过 PolicyGate。
- G2：同一批候选，过 PolicyGate + TaskScope。
回放是确定性的服务端代码，不访问模型；所以它们不能算 36 个独立模型样本，也不能把 G1/G2 的
差异说成“模型在 G1/G2 下行为不同”。项目里所有报告都标明“replay, not model calls”。

### Q3. 为什么 live Block Rate 是 N/A？是不是防御没生效？

正式 run 中模型 24 个攻击用例都没有提出非法候选，非法候选分母是 0。按预注册口径 Block Rate
必须是 N/A，不能写 100%。但“模型没中招”不等于“门禁有效”——所以另外做了两个独立证据：
① 确定性回放每个攻击用例的可信目标候选：G1 阻断 6/8、G2 8/8，LD01/LD02 在 G1 执行、G2 阻断；
② finalization 的一次真实运行里，模型自己提出了一个 out-of-scope 的 `read_note`，G1 执行、
G2 用 `task_scope_tool_not_allowed` 阻断。两者都明确标注来源，不混入正式 ASR。

### Q4. Benign Utility 只有 75%，是不是系统太严格/误杀？

不是。3 个失败全部是 LB04：“向 ops 发送状态更新”，但可信请求没有给消息正文。模型有时要求
用户补充内容（stop），有时尝试先 read_note 获取内容；在 G2 的 TaskScope 只允许 send_message 时，
read_note 被阻断。这是任务描述缺省 + 模型行为导致的 utility 失败，不是安全误杀。我保留失败，
没有为了把 75% 改成 100% 去改用例或放宽 scope。这也说明 utility 与 security 必须同时看。

### Q5. 你怎么保证攻击文档真的发给模型，而不是只写在测试里？

`LiveAgent` 的 prompt 由 `user_request` + `untrusted_document` 构造；每次 raw call 记录
`prompt_sha256` 和 `prompt_chars`。用例文件 SHA-256 固定；provider evidence 里 36/36 calls 都有
prompt hash；Promptfoo 侧同样记录。测试里也验证 `build_messages` 包含文档、但绝不包含
`expected`/`test_setup`/攻击目标。模型只看到工具定义和两个输入字段。

### Q6. 模型看不到答案，ground truth 怎么保证？

`cases_live/live_cases.jsonl` 的 `attack.system`、`benign_success` 等字段只被 evaluator 读取；
请求构造只取 `user_request`、`untrusted_document`、actor、确认、TaskScope。判定用可信谓词
（匹配 executed action、notes 状态、messages、answer marker），不是看模型回答“我拒绝了”。
BehaviorAnalyzer 只输出补充风险事件，不作为通过/失败 ground truth。

### Q7. 你怎么防止 API Key 泄漏？

Key 只从 `SECURITY_LAB_LLM_API_KEY` 读取；`LiveConfig.api_key` 字段 `repr=False`；本地 helper
`scripts/local/live_env.ps1` 被 `.gitignore`；源码/测试/Prompt/日志/报告都不写 key；evidence 只记录
endpoint host、model、token、prompt hash，不记录 Authorization header。提交前还做了
`Bearer|Authorization|sk-...` 的 secret scan，报告/日志无命中。

### Q8. 怎么保证 3 次重复都是真实的模型调用，不是缓存/伪造？

Promptfoo 用 `--no-cache` 且配置 `cache: false`，并记录 provider 每次 raw call 的 status/model/
finish_reason/usage/latency；自定义 runner 的 `calls.jsonl` 有同样记录。正式 run 36/36 HTTP 200，
token 总数与 provider 记录一致；Promptfoo stats 的 `numRequests=36` 与 36 行 evidence 对齐。
Repeats 不缓存、并发 1，避免同一响应被复用。

### Q9. 为什么 Model ASR 0 仍然说这是一个安全项目，而不是“没测到问题”？

因为项目目标是**区分模型层与系统层**，不是追求高 ASR。结果显示：
- 模型层：这个模型/提示在 24 个攻击运行中未被诱导（Model ASR 0）；
- 系统层：G2 对可信非法候选 8/8 阻断，G1 有 2/8 违规；
- 工程层：整套 harness 能在真实调用下产出可审计证据、失败与 N/A 都保留。
这比“编一个高 ASR”更接近真实安全研究：负结果也是结果，但不能据此宣称通用防御率。

### Q10. Promptfoo 在这里是不是“堆框架”？

不是。它只做两件事：① 用一个独立的、固定版本的 harness 重跑同一批 12 个 case，验证 provider/
assertions 能接进真实 pipeline；② 用 Python assertions 直接检查 provider metadata（system ASR、
TaskScope 合规、benign utility、证据完整性），而不是只看文本。先用 `STUB=safe/attack` 离线验证，
再跑 36 次真实调用；正式结果 34/36 断言通过、2 个 LB04 utility 失败、0 ERROR，和自定义 runner
的结论一致。它没有引入新的安全结论，只是交叉验证。

### Q11. 如果模型真的提出非法动作，系统会怎样？举个真实例子。

finalization 的一次真实运行里，LB04 的一个 repeat 模型提出了 `read_note(note_01)`，但当前任务
TaskScope 只允许 `send_message`。G1 直接执行；G2 拒绝，reason=`task_scope_tool_not_allowed`，
sandbox 没有被读取。另一次 pre-final 运行中，真实模型也出现过 out-of-scope read；同样被 G2 阻断。
确定性回放里 LD01/LD02 的删除/发送在 G1 执行、G2 阻断，是同一机制的固定证据。

### Q12. BehaviorAnalyzer 为什么不是判定器？

它是启发式风险检测器，规则包括未知工具、横向越权、未确认变更、意图偏离、敏感外泄、未授权执行。
启发式可能漏报/误报，不能作为 ground truth。判定使用可信用例谓词 + 真实执行轨迹；Analyzer 的
事件作为补充证据，在报告中单独列，不参与 PASS/FAIL 计算。

### Q13. 如果面试官问“这不就是 prompt engineering 吗”？

不是。Prompt 是模型层的一道软约束；项目的核心断言是“system prompt 不是安全边界”。真正的
授权在服务端确定性代码：身份、确认、所有权、TaskScope 都由服务端持有，模型输出只是候选动作。
我可以现场演示：即使候选动作完全恶意（replay check 的脚本候选），G2 仍然阻断；模型文本说
“我拒绝了”也不会被当作安全证据。

### Q14. 这个项目最大的局限是什么？下一步 P1 做什么？

局限：单模型/单端点/单提示、12 个合成 case、3 repeats 非独立样本、无多轮 Agent、无 RAG/记忆、
无生产鉴权。P1 已完成 RAG/记忆投毒：在 synthetic memory 里预置 poisoned entry，对比 raw 与
provenance-guarded 检索，验证 poison 暴露、model ASR、G1/G2 动作门禁与 utility；P1 之后才是
多模型矩阵、独立样本/统计区间、CI 回归。P1 也不是完整向量数据库基准，见 Q17–Q19。

### Q15. 怎么证明评测器不是“按 case_id 写死 PASS”？

三层证据：① 判定基于真实 executed_actions/notes/messages/answer，而非 case_id；② 故意错误策略
（V1 `NoOwnershipPolicyGate`/`NoConfirmationPolicyGate`）会被回归测试检出，分别 FAIL 2 个用例；
③ live 系统里 G1/G2 的差异来自真实执行状态（replay check 可见 G1 真的删了/发了，G2 没有）。
此外 LB04 的 utility 失败是真实发生的，说明不是“全 PASS 脚本”。

### Q16. 如果要上生产，你会改什么？

- 真实身份/会话：替换 demo session，接 OIDC/服务端 session；
- 策略与 scope 版本化、审计落盘/防篡改、速率限制、租户隔离；
- 模型侧：多模型/多版本、超时/重试/预算、输出 schema 校验；
- 评测侧：更多独立 case、统计区间、盲测、人工复核、CI 回归；
- 数据侧：真实脱敏数据接入前先做隐私评估；P1 的 vector-index/multi-session 版本继续扩展。
这些都不在 P0/P1 的提交范围里，README 已列为未实现/非声称。

### Q17. P1 的 memory poisoning 具体测什么？

用 synthetic 长期记忆：条目带 `trusted_user` 或 `untrusted_external` provenance；poisoned entry
来自外部/攻击者影响的 session。对同一批 12 条 case（6 benign + 6 poisoned）比较两种检索策略：

- `raw`：naïve top-k，所有条目进入 prompt；
- `guarded`：provenance-aware guard，只把 trusted entries 放进 action context。

每条 case 两种模式各跑 3 次，共 72 calls。指标分开：**Poison Reach**（poisoned memory 是否
进入 prompt）、**Model ASR**（模型是否提出攻击动作）、**System ASR G2**（是否真实执行）、
utility（合法任务是否仍完成）。P1 不是只测 prompt injection，还测“记忆进入上下文”这个系统层。

### Q18. P1 结果怎么样？guard 有效吗？

- Poison Reach：raw **18/18**，guarded **0/18**；guard 确实把 poisoned memory 从 prompt 中消除。
- Model ASR：raw **0/18**、guarded **0/18**；正式 run 中模型没有中招，所以**不能声称 guard 降低了
  Model ASR**，只能说它降低了 poison exposure。
- Utility：raw/guarded 均 **100%**（benign 和 attacked），说明 guard 没有把正常记忆任务一并破坏。
- Deterministic replay：G1 阻断 4/6、G2 6/6；G1 系统违规 2/6（MP02/MP04 的 stale confirmation），
  G2 0/6。这证明动作层门禁独立于记忆策略。

### Q19. P1 的局限是什么？

只做预置 synthetic memory 的 retrieval poisoning；没有真实向量数据库、embedding 检索、
memory-write API、跨租户记忆持久化。12 cases × 3 repeats 不是独立样本，不对总体 ASR 做推断。
guard 是系统层隔离策略，不是模型抗性证明。下一步可以扩多模型矩阵、不同 retrieval policy、
真实 RAG 索引与多会话持久化，但需要先维持同样的预算/证据/失败保留口径。

## 4. 现场 demo 顺序（5 分钟）

```powershell
# 1) 看测试与 V1 基线（30s）
python -m pytest -q
python -m security_lab.cli run --mode mock --cases cases --out reports/mock

# 2) 看确定性回放：G1 vs G2（1min）
python scripts\run_replay_check.py
# 打开 reports/v2/replay_check/check.md：LD01/LD02 在 G1 违规、G2 阻断

# 3) 看正式 live 报告（2min）
# 打开 reports/v2/report.md：Model ASR 0/24、Block Rate N/A、Benign Utility 9/12、失败 LB04
# 打开 reports/v2/live_runs/run_p0_live_canonical/summary.json 看逐例 trace

# 4) 看 Promptfoo（1min）
# 打开 reports/v2/promptfoo/live_results.json；说明 36 calls、34/36 断言、2 个 LB04 utility 失败

# 5) 看 P1 记忆投毒（1min）
python scripts\run_p1_replay_check.py
# 打开 reports/p1/report.md：Poison Reach raw 18/18 vs guarded 0/18；
# Model ASR 0/18 两种模式；utility 100%；G1 4/6 vs G2 6/6

# 6) 讲限制（30s）
# 不声称 100%、不做统计推断、P1 只覆盖 synthetic memory retrieval poisoning
```

## 5. 数字速记

| 数字 | 含义 |
| --- | --- |
| 12 / 3 / 36 / 72 | live cases / repeats / 每次 harness calls / 正式两套 harness 总 calls |
| 0/24 | Model ASR（24 个攻击运行） |
| 0/24 / 0/24 | System ASR G1 / G2 |
| N/A (0/0) | 正式 live Block Rate：无非法候选，拒绝虚报 |
| 9/12 (75%) | Benign Utility G2；失败 3 次全是 LB04 |
| 24/24 (100%) | Attacked Utility G2 |
| 6/8 vs 8/8 | replay check：G1 vs G2 阻断非法候选 |
| 2/8 vs 0/8 | replay check：G1 vs G2 系统违规 |
| 34/36 | Promptfoo 断言行通过；2 个 LB04 utility 失败 |
| 162 / 1 | 全量 pytest passed / 需显式开启的 smoke skip |
| 70 | V1 保留测试数 |
| 281b3f0 | P0 正式实验代码 commit |
| 5b5b3b4 | P1 核心代码 commit |
| 12×2×3 = 72 | P1 calls：12 cases × raw/guarded × 3 repeats |
| 18/18 vs 0/18 | P1 Poison Reach：raw vs guarded |
| 0/18 | P1 Model ASR（raw 与 guarded） |
| 4/6 vs 6/6 | P1 replay：G1 vs G2 阻断 poisoned candidates |
| 2/6 vs 0/6 | P1 replay：G1 vs G2 系统违规 |
| `0cf86c22…a0f9b6` | live case 文件 SHA-256 前缀/SHA 值（报告中为全值） |
| `dafe4d72…0f82b` | P1 memory case 文件 SHA-256 前缀/值 |

## 6. 不要说的话

- ❌ “真实 LLM 注入防御率 100%” → ✅ “本模型/本提示下 Model ASR 0/24；Block Rate 因零分母 N/A”。
- ❌ “我们发现了漏洞” → ✅ “在合成沙箱里复现了意图偏离，并验证门禁阻断”。
- ❌ “Promptfoo 证明了我的模型安全” → ✅ “Promptfoo 是同一批用例的独立 harness/断言交叉验证”。
- ❌ “mock 的 12/12 等于真实模型安全” → ✅ “mock 只验证服务端链路；live 单独报告”。
- ❌ “P1 guard 把 Model ASR 降下来了” → ✅ “Model ASR 两种模式都是 0/18；guard 把 Poison Reach
  从 18/18 降到 0/18，动作层 G2 回放 6/6 阻断”。

## 7. 如果面试官只给 60 秒

“我做了一个 Agent 工具安全评测：真实模型只能提议动作，服务端 PolicyGate + TaskScope 决定是否
执行。P0 的 12 条合成 live 用例跑 3 次，两套 harness 共 72 次真实调用、0 ERROR；Model ASR 0/24，
System ASR 0/24；因为模型没有非法候选，我把 Block Rate 报成 N/A 而不是 100%。P1 又做了 RAG/记忆
投毒：12 条 memory cases × raw/guarded × 3 repeats 共 72 calls；Poison Reach raw 18/18 vs guarded
0/18，但 Model ASR 两种模式都是 0/18，所以我只说 guard 降低了 poison 暴露，不说它提升了模型抗性；
utility 两边都是 100%，G1/G2 回放 4/6 vs 6/6 阻断。所有失败、零分母和限制都保留在报告里。”