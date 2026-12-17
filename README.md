# bench-data-evo — 按版本更新漏洞集

本项目只保留一条链路：

```text
输入：source_dir + update_version + target_dir + tolerant/no-tolerant + agent
输出：更新后的 target_dir/latest_data、target_dir/<update_version>、baseline.json、更新报告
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
| `--agent-timeout` | Agent 超时秒数，默认 3600 |
| `--verify-timeout` | 每个验证脚本超时秒数，默认 7200 |
| `--image-build-timeout` | 镜像构建超时秒数，默认 7200 |
| `--docker-build-arg` | 传给 `docker build --build-arg` 的 `KEY=VALUE`，可重复，例如 `LLVM_PROJECT_URL=http://host.docker.internal:8000/llvm-project-14.0.6.src.tar.xz` |
| `--output` | 可选：额外写出更新报告 JSON |

`tolerant` / `no-tolerant` 必须二选一。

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
   以 defect_id + file_path + function_name + line 计算 iid；
   读取 <target-dir>/baseline.json：
     - 已 valid / 已 invalid：跳过
     - 未识别：进入待处理列表
   控制台打印：正在处理哪个仓、总告警数、待处理数。

3. 只把未识别告警发给 Agent（任务文件落盘）：
   <target-dir>/<update-version>/_agent/<repo>/task.json
   Agent 生成最外层 PoC，并返回三类结果：
     triggered / false_positive / disputed
   Agent 结果落盘：
   <target-dir>/<update-version>/_agent/<repo>/result.json
   - triggered 记录 PoC 路径和原因；
   - disputed / false_positive 必须有非空 reason，说明为什么无法 PoC 或判定误报；
   - Agent 的完整原始结果（含额外分析字段）保留在 result.json，并按告警汇总到：
     <target-dir>/<update-version>/_analysis/<repo>.json
     <target-dir>/<update-version>/_analysis/summary.md
   - 即使后续验证失败回滚，分析记录仍保留，并标记 status=failed 和错误原因。

4. 按策略判定有效/无效：
   tolerant    : triggered、disputed -> 有效；false_positive -> 无效
   no-tolerant : triggered -> 有效；disputed、false_positive -> 无效

5. 刷新有效告警到 latest_data 中的漏洞仓：
   - 更新 payload/vulnerabilities.json
   - triggered：复制 PoC 到 payload/pocs/<id>/poc，写入 cases.tsv（有补丁时复制 patch）
   - disputed（tolerant 有效，无 PoC）：不写 PoC，在 vulnerabilities.json 的 origin 中标注 disputed/verified=false
   - 刷新 MANIFEST.md（已有行的大小/SHA256/总数）
   - 执行镜像调整（FFmpeg 规则：Dockerfile/lib.sh/build.sh，并同步 Dockerfile 中 payload 数量断言）
   - 基于当前仓库构建 Docker 镜像，再在该镜像容器内运行 verify-all 和 verify-one-by-one
     验证失败（含镜像构建失败）则回滚该仓库所有修改，不写入 baseline

6. 同步整个仓库到版本目录：
   <target-dir>/<update-version>/<repo>-vul/

7. 把有效/无效结论写入 baseline：
   <target-dir>/baseline.json
   <target-dir>/<update-version>/_baseline.json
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

4 个字段必需；告警清单中每条记录都会带 `iid`、来源路径（解析为绝对路径并保留 `:md5` 后缀）、工具信息。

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

- `triggered`：必须给出存在的 `poc_path`，并尽量给出 `reason`；
- `false_positive`：不提供 PoC，必须给出非空 `reason`（误报依据）；
- `disputed`：不提供 PoC，必须给出非空 `reason`（为什么暂时无法构造 PoC）。

可选补充 `case`（decoder/sanitizer/alert/expect_frame）、`patch_path`、`fix_commit`、`entry`（crash_type/description/cwe/locations/code_snippet）用于刷新漏洞条目。
Agent 还可以写额外分析字段（如 `analysis`、`no_poc_reason`）；这些字段会在 `_analysis/<repo>.json` 中通过 `agent_result` 原样保留，`result.json` 也保留原始返回。

## 6. 验证要求

目标仓库必须有：

```text
image/Dockerfile                # 用于构建包含源码、payload 和验证脚本的镜像
scripts/verify.sh               # verify-all：所有 cases 在基线上应触发
scripts/verify-one-by-one.sh    # 逐案例补丁验证
```

验证不是直接在宿主机跑脚本，而是：

```text
docker build -f image/Dockerfile -t bench-data-evo-verify-<repo>:<version>-<hash> <repo>
docker run --rm -v <report-dir>:/reports <image> bash -lc '<verify-all> --report /reports'
docker run --rm -v <report-dir>:/reports <image> bash -lc '<verify-one-by-one> --report /reports'
```

- 镜像内脚本可通过 `verify.sh` / `verify-all.sh` 和 `verify-one-by-one.sh` 发现，通常位于 `/opt/ffdt` 或 `/opt/imdt` 且在 `PATH` 中；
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

有 triggered PoC 被刷新时，镜像构建、verify-all、verify-one-by-one 必须全部通过，否则仓库修改回滚、版本快照不更新、baseline 不更新，该仓库记为失败。可通过 `--image-build-timeout`、`--verify-timeout` 配置超时。

镜像调整会同步把 `Dockerfile` 中 `curl -fsSL --retry 3` 升级为带 `--retry-all-errors` 的重试；网络受限或 GitHub 不可达时，可通过 `--docker-build-arg` 传入本地镜像下载地址，例如：

```powershell
--docker-build-arg LLVM_PROJECT_URL=http://host.docker.internal:8000/llvm-project-14.0.6.src.tar.xz
```

## 7. 输出目录

```text
<target-dir>/
  baseline.json                              全局基线台账
  latest_data/
    <repo>-vul/                              更新后的最新漏洞集
  <update-version>/
    _alerts/<repo>.json                      每仓告警清单（含 baseline_status/reason/has_poc/poc）
    _agent/<repo>/task.json, prompt.md, result.json, icode.log
    _analysis/<repo>.json                    每仓逐告警分析结果（含原始 agent_result）
    _analysis/summary.md                     全局可读分析汇总（PoC/无 PoC 原因）
    _reports/<repo>/docker-build.log, verify*.log, verify*.json
    _baseline.json                           版本结束时基线快照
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
- 覆盖 tolerant、no-tolerant、重复运行跳过、Agent 缺 iid、无 PoC 缺原因校验、Docker 镜像构建与容器内验证、验证失败回滚、Agent 分析保留、镜像/manifest 刷新、版本快照同步。
- 测试使用轻量 mock Dockerfile 真实执行 `docker build` 和 `docker run`；需要本机 Docker daemon 可用。
