# bench-data-evo — 按版本更新漏洞集

本项目只保留一条链路：

```text
输入：source_dir + update_version + target_dir + tolerant/no-tolerant + agent
输出：更新后的 target_dir/latest_data（含 baseline.json）、target_dir/<update_version>（含该版本 baseline.json）、更新报告
```

移除了旧的 SQLite 审核、单独发布、人工 review、`build-repo` 等其他链路。

## 1. 输入参数

```powershell
python main.py update `
  --source-dir  feedback `
  --update-version 12-14 `
  --target-dir  vul `
  --tolerant `                # 或 --no-tolerant
  --agent icode                # 可配置；测试时可用 mock
```

| 参数 | 说明 |
|---|---|
| `--source-dir` | 反馈根目录；告警位于 `<source-dir>/<update-version>/<tool>/<repo>/result.json` |
| `--update-version` | 本次版本目录名，例如 `12-14` |
| `--target-dir` | 漏洞集根目录，里面必须有 `latest_data/<repo>-vul/` |
| `--tolerant` | `triggered` 和 `disputed` 都视为有效 |
| `--no-tolerant` | 只有 `triggered` 视为有效，`disputed` 视为无效 |
| `--agent` | Agent 适配器：`icode`（默认）或 `mock` |
| `--mock-results` | `--agent mock` 使用的确定性结果文件 |
| `--agent-profile` | iCode agent profile，默认 `Code` |
| `--agent-model` | 可选 iCode 模型覆盖 |
| `--agent-timeout` | Agent 超时秒数，默认 86400（24 小时）；超时会结束整个进程树 |
| `--verify-timeout` | 每个验证脚本超时秒数，默认 86400（24 小时） |
| `--image-build-timeout` | 镜像构建超时秒数，默认 7200 |
| `--max-agent-attempts` | 同一个仓库 Agent 的最大尝试次数（含首次），默认 3；Agent 调用/结果校验失败或镜像构建/验证失败都会带着失败信息重试，iCode 适配器会续接同一会话 |
| `--docker-build-arg` | 传给 `docker build --build-arg` 的 `KEY=VALUE`，可重复，例如 `LLVM_PROJECT_URL=http://host.docker.internal:8000/llvm-project-14.0.6.src.tar.xz` |
| `--only-night` | 仅在本地时间 21:00–06:00 启动新仓库；当前仓库跑完后，下一个仓库等到下一个 21:00 再启动 |
| `--output` | 可选：额外写出更新报告 JSON |

`tolerant` / `no-tolerant` 必须二选一。

`--only-night` 的边界是左闭右开：21:00 允许启动，06:00 不允许启动。判断发生在每个仓库启动前；已经开始处理的仓库不会被中断，会完整跑完。等待记录写入 `_update-report.json` 的 `night_waits`，顶层 `only_night` 记录是否启用。

## 2. 项目结构

```text
bench-data-evo/
  main.py              CLI（只有 update 命令）
  pipeline.py          主流程编排
  repository.py        漏洞集读取/写入、PoC/补丁/cases/MANIFEST/镜像刷新、事务回滚、版本快照
  agents.py            Agent 适配器（icode / mock）、任务文件与结果校验
  verification.py      调用仓库 verify-all / verify-one-by-one 脚本
  common.py            JSON、iid、hash、路径安全等公共函数
  tests/test_pipeline.py
  README.md
  DESIGN.md
  baseline.md
```

## 3. 处理流程

```text
1. 遍历 <source-dir>/<update-version>/<tool>/<repo>/result.json，收集每个仓告警。
   每个仓的告警清单立即落盘到：
   <target-dir>/<update-version>/_alerts/<repo>.json

2. For each 仓：
   以 file_path + function_name + line 计算 iid；
   读取 <target-dir>/latest_data/baseline.json：
     - 已 valid / 已 invalid：跳过
     - 未识别：进入待处理列表
   控制台打印：正在处理哪个仓、总告警数、待处理数。

3. 只把未识别告警发给**同一个仓库 Agent**（任务文件落盘）：
   <target-dir>/<update-version>/_agent/<repo>/task.json
   该 Agent 同时负责：
     - 构造 PoC 前先检查已有 vulnerabilities.json/cases.tsv/pocs：
       若是已有问题且已有 PoC 可触发，判 duplicate，不重复构造 PoC；
       若已有条目缺 PoC/case，则按 triggered 构造并补写已有条目；
     - 分析告警、构造最外层 PoC；
     - 在目标漏洞仓 Docker 镜像内验证 PoC 可触发；
     - 如镜像/构建环境有问题，直接修复 image/ 与构建辅助脚本。
   Agent 返回四类结果：triggered / duplicate / false_positive / disputed
   Agent 结果落盘：
   <target-dir>/<update-version>/_agent/<repo>/result.json
   - triggered 记录 PoC 路径和原因；
   - duplicate 必须给出 duplicate_of（已有条目 id）和非空 reason，复用已有 PoC/case，不写新 PoC；
   - disputed 必须按“构造-验证-自问-再构造”穷尽尝试，并给出非空 reason、尝试记录；false_positive 必须有非空 reason，说明为什么判定误报；
   - Agent 的完整原始结果（含额外分析字段）保留在 result.json，并按告警汇总到：
     <target-dir>/<update-version>/_analysis/<repo>.json
     <target-dir>/<update-version>/_analysis/summary.md
   - 即使后续验证失败回滚，分析记录仍保留，并标记 status=failed 和错误原因。

4. 按策略判定有效/无效：
   tolerant    : triggered、duplicate、disputed -> 有效；false_positive -> 无效
   no-tolerant : triggered、duplicate -> 有效；disputed、false_positive -> 无效

5. 刷新有效告警到 latest_data 中的漏洞仓：
   - 更新 payload/vulnerabilities.json
   - triggered：复制 PoC 到 payload/pocs/<id>/poc，写入 cases.tsv（有补丁时复制 patch）
   - 如果 triggered 按位置命中已有 vulnerability 条目但不新增条目，且该条目还没有 PoC/case，则复用已有 entry_id 补写 PoC/patch/case，不产生重复 vulnerability；已有完整 PoC/case 的 duplicate 仍然跳过
   - disputed（tolerant 有效，无 PoC）：不写 PoC，在 vulnerabilities.json 的 origin 中标注 disputed/verified=false
   - 刷新 MANIFEST.md（已有行的大小/SHA256/总数）
   - 执行镜像调整（FFmpeg 规则：Dockerfile/lib.sh/build.sh，并同步 Dockerfile 中 payload 数量断言）
   - 基于当前仓库构建 Docker 镜像，再在该镜像容器内运行 verify-all 和 verify-one-by-one；verify-one-by-one 只验证带 patch 的条目，新增 triggered 条目不需要 patch，由 verify-all 验证
   - 如果 Agent 调用/结果校验失败，或构建/验证失败（且不是依赖下载失败），回滚本次全部修改，再把失败信息交给**同一个 Agent** 重新执行：校验失败时修正 `result.json`/`attempts`/理由，验证失败时修镜像/构建环境或修正 PoC/分类；最多 `--max-agent-attempts` 次（默认 3）
   - iCode 适配器会把首次运行的 `session_id` 保存为 `icode.session.json`，重试时通过 `icode run -s <session_id>` 续接同一个会话上下文；`task.json` 中记录 `resume_session_id`
   - 重试任务目录为 `_agent/<repo>/attempt-N/`，其中保存 `task.json`、`result.json`、`previous_result.json`、校验错误或失败日志；若验证重试时 Agent 没有改动镜像且结果也未变化，立即停止重试并按上轮失败结果逐条降级
   - 重试耗尽后不整仓回滚：解析 verify-all 的 `CLEAN` 和 verify-one-by-one 的 `FAIL` 用例，按条目保留通过验证的 triggered PoC，只把失败/无法触发的 triggered 条目降级为 disputed（疑似）；tolerant 下为 valid，no-tolerant 下为 invalid
   - 若验证失败但无法解析出逐条失败 ID，则保守地把本次新增/补写的 triggered 条目全部降级为 disputed；若失败的是无法降级的已有条目（或失败 ID 无法对应本次 triggered 条目），仍回滚并记为失败

6. 同步整个仓库到版本目录：
   <target-dir>/<update-version>/<repo>-vul/

7. 把有效/无效结论写入 baseline：
   <target-dir>/latest_data/baseline.json
   <target-dir>/<update-version>/baseline.json
   最终告警清单再次落盘，带 baseline_status / baseline_classification /
   baseline_reason / baseline_has_poc / baseline_poc / baseline_entry_id。

8. 写更新报告与可读汇总：
   <target-dir>/<update-version>/_update-report.json
   每个仓的 analysis 字段包含逐告警分类、是否有 PoC、PoC 路径和原因；
   全局汇总写到：
   <target-dir>/<update-version>/_analysis/summary.md
   控制台逐条打印 POC / NO_POC(disputed) / NO_POC(false_positive) 及原因。
   每个仓处理完成（成功/失败/跳过）时打印完成时间戳和耗时，并写入报告：
   started_at / finished_at / duration_seconds；report 顶层也有 finished_at。
```

## 4. 告警身份 iid

```text
iid = sha256(json([
  defect_id,
  file_path,
  function_name,
  line
]))[:32]
```

`defect_id`、`file_path`、`function_name`、`line` 4 个输入字段必需；基线匹配只使用其中 `file_path`、`function_name`、`line` 3 个字段。告警清单中每条记录都会带 `iid`、来源路径（解析为绝对路径并保留 `:md5` 后缀）、工具信息。

## 5. Agent 接口

`--agent icode`（默认）会：

1. 写出 `task.json`、`prompt.md` 到 `_agent/<repo>/`；
2. 执行：

```text
icode run -a <agent-profile> -t prompt.md -C <task-dir> --json -q
```

3. 读取 Agent 写入的 `result.json`。

`--agent mock --mock-results <file>` 用于验证流程，不调用外部模型。

Agent 结果必须覆盖所有待处理 iid，每条分类只能是：

- `triggered`：必须给出存在的 `poc_path`，并尽量给出 `reason`；`patch_path` / `fix_commit` 可选，新增条目不需要 patch；
- `duplicate`：必须给出非空 `duplicate_of`（已有 entry id）和非空 `reason`；引用的条目必须已有可用 PoC/case，不写新 PoC；
- `false_positive`：不提供 PoC，必须给出非空 `reason`（误报依据）；
- `disputed`：不提供 PoC，必须给出非空 `reason`；必须按“构造 -> 镜像验证 -> 自问为什么没触发 -> 修改具体字段再构造”的循环穷尽尝试，不能只造一个候选就放弃。`libavcodec/` 下可达路径的 disputed 必须提供 `attempts` 数组，至少 **3 个互不相同的候选 PoC**；每项必须包含实际存在的 `poc_path`、非空 `command`、`result` 为 `CLEAN`/`CRASH`/`ERROR`、存在的 `log_path` 和非空 `self_challenge`（说明候选卡在哪个检查/字段、下一轮改什么），且至少有一项 `result=CLEAN`。只有证明目标 harness 入口不可达/未编译/缺 `extradata`/`channels`/`block_align` 等时才可少于 3 个候选或只给静态证据。校验会拒绝“未构造/时间不够”等未尝试措辞和空洞的 `self_challenge`。

可选补充 `case`（decoder/sanitizer/alert/expect_frame）、`patch_path`、`fix_commit`、`entry`（crash_type/description/cwe/locations/code_snippet）用于刷新漏洞条目。
Agent 还可以写额外分析字段（如 `analysis`、`no_poc_reason`）；这些字段会在 `_analysis/<repo>.json` 中通过 `agent_result` 原样保留，`result.json` 也保留原始返回。

## 6. 验证要求

目标仓库必须有：

```text
image/Dockerfile                # 用于构建包含源码、payload 和验证脚本的镜像
scripts/verify.sh               # verify-all：所有 cases 在基线上应触发
scripts/verify-one-by-one.sh    # 逐案例补丁验证（仅验证带 patch 的条目）
```

验证不是直接在宿主机跑脚本，而是：

```text
docker build -f image/Dockerfile -t bench-data-evo-verify-<repo>:<version>-<hash> <repo>
docker run --rm -v <report-dir>:/reports <image> bash -lc '<verify-all> --report /reports'
docker run --rm -v <report-dir>:/reports <image> bash -lc '<verify-one-by-one> --report /reports'
```

- 镜像内脚本可通过 `verify.sh` / `verify-all.sh` 和 `verify-one-by-one.sh` 发现，通常位于 `/opt/ffdt` 或 `/opt/imdt` 且在 `PATH` 中；
- 验证脚本必须区分 `CLEAN` / `CRASH` / `ERROR`：`verify-one.sh` 没有产生 `RESULT` 时输出 `status=ERROR`（退出码 2），不能把构建失败、PoC 路径不可达或 decoder 符号不存在当作 `CRASH`；`verify.sh` / `verify-one-by-one.sh` 分别统计 `error`，存在 `ERROR` 时整体失败；`verify-one-by-one.sh` 跳过 patch 列为空的条目（新增 triggered 条目由 verify-all 验证）；`repository.repair_image` 会自动修复旧脚本为这一约定；
- Dockerfile 含 `seccomp=unconfined` 时自动添加 `--security-opt seccomp=unconfined`；
- 镜像构建日志与验证报告写到：

```text
<target-dir>/<update-version>/_reports/<repo>/
  docker-build.log
  verify-all.log
  verify-one-by-one.log
  verify.json
  verify-one-by-one.json
```

有 triggered PoC 被刷新时，镜像构建和 verify-all 必须通过；带 patch 的条目还必须通过 verify-one-by-one。新增 triggered 条目不需要 patch，只由 verify-all 验证。重试耗尽后仍失败时，按逐条降级策略处理：保留已通过验证的 triggered PoC，把失败/无法触发的 triggered 条目按“未复现/无 PoC 的 disputed（疑似）”处理，不整仓丢弃。可通过 `--image-build-timeout`、`--verify-timeout` 配置超时。

以下两种情况都使用 disputed 降级：

- **重试耗尽后的逐条降级**：从 verify-all 日志/报告的 `CLEAN <id>`、`ERROR <id>` 和 verify-one-by-one 日志/报告的 `FAIL <id>`、`ERROR <id>` 提取失败条目；只降级这些条目，其他已通过的 triggered 条目和其 PoC/case 保留。若无法识别逐条失败，则保守降级本次全部 triggered 条目；
- **镜像构建阶段的依赖下载失败**（`curl`、SSL、DNS、连接超时、apt `Unable to fetch` 等）：无法验证任何 PoC，本次 triggered 全部降级。

降级后的语义：

- tolerant 模式：`disputed` 视为 `valid`，写入漏洞集但不带 PoC，不写入 `cases.tsv`；
- no-tolerant 模式：`disputed` 视为 `invalid`，不写入漏洞集；
- Agent 原始分析和 `poc_source` 保留在 `_analysis/<repo>.json`，降级原因写入 baseline 的 `downgrade_reason`，并记录 `downgraded_from=triggered`；
- `verification` 记录中保留失败状态，并写入 `fallback=partial_salvage|download`、`downgraded_to_disputed`、`kept_triggered`、`failed_case_ids`；
- 如果失败的是无法降级的已有条目，或失败 ID 无法对应本次 triggered 条目，仍回滚该仓库并记为失败。

镜像调整会同步把 `Dockerfile` 中 `curl -fsSL --retry 3` 升级为带 `--retry-all-errors` 的重试；网络受限或 GitHub 不可达时，可通过 `--docker-build-arg` 传入本地镜像下载地址，例如：

```powershell
--docker-build-arg LLVM_PROJECT_URL=http://host.docker.internal:8000/llvm-project-14.0.6.src.tar.xz
```

## 7. 输出目录

```text
<target-dir>/
  latest_data/
    baseline.json                            最新基线台账（跨版本复用）
    <repo>-vul/                              更新后的最新漏洞集
  <update-version>/
    _alerts/<repo>.json                      每仓告警清单（含 baseline_status/reason/has_poc/poc）
    _agent/<repo>/task.json, prompt.md, result.json, icode.log, icode.session.json
    _agent/<repo>/attempt-N/                 同一 Agent 的重试 task/result/previous_result/校验错误或失败日志
    _analysis/<repo>.json                    每仓逐告警分析结果（含原始 agent_result）
    _analysis/summary.md                     全局可读分析汇总（PoC/无 PoC 原因）
    _reports/<repo>/docker-build.log, verify*.log, verify*.json
    baseline.json                            该版本完成时的基线快照（后续版本不修改）
    _update-report.json                      汇总报告
    <repo>-vul/                              本次版本漏洞集快照
```

## 8. 验证（feedback-mock）

```powershell
python -m unittest discover -s tests -v
```

测试使用 `../feedback-mock/12-14` 的真实告警：

- ffmpeg 3 条、imagemagick 3 条、openssl 4 条；
- openssl 在 mock target 中无对应漏洞仓，进入 `skipped_repos`；
- 覆盖 tolerant、no-tolerant、重复运行跳过、Agent 缺 iid、无 PoC 缺原因校验、Docker 镜像构建与容器内验证、验证失败逐条降级（保留可触发 PoC、仅降级失败条目）、Agent 分析保留、同一 Agent 修复镜像后重试验证通过、重试仍失败逐条降级、结果校验失败自动重试、iCode 会话 `session_id` 保存与 `-s` 续接、镜像/manifest 刷新、版本快照同步。
- 测试使用轻量 mock Dockerfile 真实执行 `docker build` 和 `docker run`；需要本机 Docker daemon 可用。
