# bench-data-evo 设计说明（按版本更新漏洞集）

## 1. 范围与目标

### 1.1 唯一保留的链路

本项目只保留一个核心能力：

> 给定一个已有漏洞集根目录 `target_dir`、一组新版本的工具反馈 `source_dir/update_version`，按告警逐条识别/验证，刷新出新的漏洞集和版本快照，并维护可持续复用的基线结论台账。

其他链路（SQLite 审核工作流、人工 review、单独发布 bundle、`build-repo`、按版本更新之外的历史命令等）已移除。

### 1.2 输入

```text
source_dir        反馈根目录
update_version    版本目录名，例如 12-14
target_dir        漏洞集根目录，包含 latest_data/
tolerant          tolerant / no-tolerant 二选一
agent             Agent 适配器，默认 icode，可配置
```

可选参数：

```text
--mock-results      mock Agent 的确定性结果（测试/验证用）
--agent-profile     iCode agent profile，默认 Code
--agent-model       iCode 模型覆盖
--agent-timeout     Agent 超时时间（秒，默认 86400 / 24 小时）
--verify-timeout    verify-all / verify-one-by-one 单项超时时间（秒，默认 86400 / 24 小时）
--image-build-timeout  镜像构建超时（秒）
--docker-build-arg 传给 docker build 的 KEY=VALUE，可重复
--only-night        仅在本地时间 21:00-06:00 启动新仓库；当前仓库跑完后再等待
--output            额外写出报告 JSON 的路径
```

### 1.3 输出

```text
<target_dir>/latest_data/<repo>-vul/            刷新后的最新漏洞仓
<target_dir>/<update_version>/<repo>-vul/       同版本的漏洞仓快照
<target_dir>/<update_version>/_alerts/<repo>.json
<target_dir>/<update_version>/_agent/<repo>/...
<target_dir>/<update_version>/_agent/<repo>/attempt-N/...   # 同一 Agent 重试
<target_dir>/<update_version>/_analysis/<repo>.json
<target_dir>/<update_version>/_analysis/summary.md
<target_dir>/<update_version>/_reports/<repo>/...
<target_dir>/<update_version>/baseline.json
<target_dir>/<update_version>/_update-report.json
<target_dir>/latest_data/baseline.json
```

### 1.4 明确不做的事

- 不修改 `source_dir` 下的工具原始报告；
- 不绕过 Agent 直接伪造告警验证结论；
- 不把未识别的告警当成已处理；
- 验证失败时不保留未通过验证的 PoC；重试耗尽后仅保留已通过验证的 triggered PoC，失败条目降级为 disputed（疑似），无法降级的失败才整仓回滚；
- 不把“未触发”自动判成“误报”，只有 Agent 明确给出 `false_positive` 才记为无效误报。

---

## 2. 总体架构

### 2.1 模块职责

```text
bench-data-evo/
├─ main.py            CLI 入口，只暴露 update 子命令
├─ pipeline.py        主流程编排、告警收集、基线判定、Agent 调度、报告
├─ agents.py          Agent 适配器（icode / mock）、任务契约、结果校验
├─ repository.py      漏洞仓读写、PoC/补丁/cases 更新、镜像修复、
│                     MANIFEST 刷新、事务回滚、版本快照同步
├─ verification.py    verify-all / verify-one-by-one 脚本执行与报告解析
├─ common.py          JSON 原子写、sha256、iid、路径安全、异常类型
├─ tests/test_pipeline.py
├─ README.md          使用说明
├─ DESIGN.md          本文档
└─ baseline.md        基线台账说明
```

### 2.2 调用关系

```text
main.py
  └─ pipeline.run_update
       ├─ pipeline.collect_alerts
       ├─ pipeline.load_baseline / save_baseline
       ├─ agents.run_agent
       │    ├─ _run_icode
       │    └─ _mock_results
       ├─ agents.validate_agent_results
       ├─ agents.build_prompt（包含重试失败日志）
       ├─ agents._mock_results（支持 attempts / image_repairs）
       ├─ repository.build_entry / upsert_catalog_entry
       ├─ repository.write_poc / write_patch / write_case_row
       ├─ repository.repair_image / refresh_manifest
       ├─ verification.run_repo_verification
       │    ├─ scripts/verify.sh
       │    └─ scripts/verify-one-by-one.sh
       ├─ repository.FileTransaction
       └─ repository.sync_version_snapshot
```

### 2.3 哪些部分由程序执行，哪些由 Agent 执行

程序负责：

- 遍历工具和仓库目录；
- 告警清单解析与落盘；
- iid 计算、基线读取、已有结论跳过；
- 任务文件准备、Agent 调用、结果校验；
- tolerant/no-tolerant 策略；
- 漏洞集、PoC、补丁、cases、MANIFEST、镜像定义刷新；
- verify-all / verify-one-by-one 调度；
- 事务回滚、版本快照、基线刷新、报告和控制台汇总。

Agent 只负责（一个仓库 Agent 统一负责）：

- 读取某个仓库的未识别告警和对应代码仓；
- 按此前标准构造最外层 PoC；
- 在目标漏洞仓 Docker 镜像内验证 triggered PoC 能触发；
- 如果镜像/构建环境失败，修复 `image/` 与构建辅助脚本；
- 构造 PoC 前检查已有漏洞集；同问题且已有 PoC/case 可触发则判 duplicate；缺 PoC/case 则按 triggered 构造并补写；
- 对每条告警给出四分类之一（triggered / duplicate / false_positive / disputed）；
- 对 triggered 提供 PoC 与可选的漏洞元数据/补丁信息。

pipeline 负责把 Agent 结果写入仓库、执行固定镜像修复、构建镜像并运行容器内 verify-all/verify-one-by-one；调用/结果校验失败或验证失败时都会回滚并把失败信息交回同一个 Agent 重试，iCode 适配器保存并复用 `session_id`。

---

## 3. 告警收集与落盘

### 3.1 输入目录遍历

```text
<source_dir>/<update_version>/<tool_dir>/<repo_dir>/result.json
```

遍历规则：

- 只处理存在 `result.json` 的仓库目录；
- `tool_dir`、`repo_dir` 按名字排序，保证输出稳定；
- `repo` 取 `repo_dir.name`。

支持的 `result.json` 告警列表字段：

```text
answer.defect_list       （当前工具结果格式）
defect_list
defects
findings
```

如果不存在任何列表，则该 `result.json` 贡献 0 条告警（记录 `raw_defects=0`）。

### 3.2 单条告警规范化

必需四字段：

```json
{
  "defect_id": "CWD-1296",
  "file_path": "libavcodec/diracdec.c",
  "function_name": "global_mv",
  "line": "1392"
}
```

兼容读取 `file`、`function`，但输出统一为上述字段。规范化规则：

- `defect_id` / `function_name`：转字符串并去首尾空白；
- `file_path`：转字符串、去空白、反斜杠统一为 `/`；
- `line`：保持字符串（支持非数字行号场景）；
- 缺少任一必需字段直接报错，错误信息包含 `result.json` 路径和 `defect[index]`，避免静默丢告警。

附加保留字段：

```text
defect_name / description / rule_id / source / source_tool / external_id
```

### 3.3 来源路径解析

`source` 通常是工具报告内部引用，可能带 `:<32位md5>` 后缀。程序：

1. 拆出 md5 后缀；
2. 依次尝试解析为：
   - 绝对路径；
   - 相对 `repo_dir`；
   - 相对 `tool_dir`；
   - 相对 `version_root`；
   - 相对 `repo_dir/result`；
3. 选择第一个存在的路径并转为绝对路径；
4. 若都不存在，保留第一个候选的绝对路径；
5. 如果原引用有 md5 后缀，最终仍以 `绝对路径:md5` 形式写入 `source`。

### 3.4 告警清单落盘

每个仓库的清单文件：

```text
<target_dir>/<update_version>/_alerts/<repo>.json
```

结构：

```json
{
  "repo": "ffmpeg",
  "update_version": "12-14",
  "source_dir": "C:\\...\\feedback-mock",
  "raw_alert_count": 3,
  "tools": [
    {
      "tool": "codeinsight_raw_20261214",
      "repo": "ffmpeg",
      "result_json": "C:\\...\\result.json",
      "source_tool": "codeinsight",
      "external_id": "external/ffmpeg/17f63d",
      "raw_defects": 3
    }
  ],
  "alerts": [
    {
      "iid": "e875fcdb...",
      "defect_id": "CWD-1296",
      "defect_name": "整数溢出",
      "file_path": "libavcodec/alsdec.c",
      "function_name": "multiply",
      "line": "1404",
      "source": "C:\\...\\file.json:b78d...",
      "source_path": "C:\\...\\file.json",
      "tool": "codeinsight_raw_20261214",
      "source_tool": "codeinsight",
      "external_id": "external/ffmpeg/17f63d",
      "result_json": "C:\\...\\result.json",
      "sources": [ ... ],
      "duplicate_count": 0,
      "baseline_status": "unrecognized | valid | invalid",
      "baseline_classification": "triggered | false_positive | disputed",
      "baseline_reason": "...",
      "baseline_has_poc": true,
      "baseline_poc": "pocs/upd-e875.../poc",
      "baseline_entry_id": "upd-e875...",
      "baseline_published": "added | updated | duplicate | none"
    }
  ]
}
```

落盘时机：

1. 收集完成后、进入任何 Agent 调用前先写一次；
2. 每个仓库处理结束（成功或失败）后再写一次，确保 `baseline_status` 反映最新结论。

### 3.5 同 iid 去重

同一仓库内，如果不同工具/不同条目产生相同四字段，则视为同一条告警：

- 只保留第一条为 `alerts` 中的主记录；
- 所有来源信息追加到 `sources`；
- `duplicate_count = len(sources) - 1`；
- 顶层 `raw_alert_count` 保留原始条目总数，`alerts` 长度是去重后数量。

---

## 4. 基线（iid）与已有结论

### 4.1 iid 计算

```text
iid = sha256(
  json.dumps(
    [file_path, function_name, line],
    ensure_ascii=False,
    separators=(",", ":")
  )
)[:32]
```

输入字段按 3.2 规范化后参与计算。iid 只由 `file_path`、`function_name`、`line` 三个字段决定，不包含 `defect_id` 和仓库名；但 baseline 按 `repos[repo][iid]` 分层存储，因此跨仓库不会冲突。

### 4.2 全局台账

文件：

```text
<target_dir>/latest_data/baseline.json
```

结构：

```json
{
  "schema_version": 1,
  "repos": {
    "<repo>": {
      "<iid>": {
        "iid": "...",
        "repo": "ffmpeg",
        "alert": { "defect_id": "...", "file_path": "...", "function_name": "...", "line": "...", "...": "..." },
        "classification": "triggered | false_positive | disputed",
        "status": "valid | invalid",
        "tolerant": true,
        "reason": "...",
        "update_version": "12-14",
        "updated_at": "...",
        "entry_id": "upd-...",
        "published": "added | updated | duplicate | none",
        "has_poc": true,
        "poc": "pocs/upd-.../poc",
        "disputed": false
      }
    }
  }
}
```

### 4.3 三种既有状态

```text
已有记录 status=valid   -> 告警已被识别为有效      -> 跳过
已有记录 status=invalid -> 告警已被识别为误报/无效 -> 跳过
无记录 / 无效 status    -> 告警未被识别过          -> 进入待处理
```

`classification` 保存 Agent 原始四分类，`status` 是套用 tolerant/no-tolerant 后的最终结论：

| classification | tolerant | no-tolerant |
|---|---|---|
| `triggered` | `valid` | `valid` |
| `duplicate` | `valid` | `valid` |
| `disputed` | `valid` | `invalid` |
| `false_positive` | `invalid` | `invalid` |

因此，在 no-tolerant 下 `disputed` 也会被记为 `invalid` 并写入 baseline，下次不会重复调用 Agent；在 tolerant 下 `disputed` 会被记为 `valid` 且保留在漏洞集中并标注。

### 4.4 何时写 baseline

- 处理前只读 baseline，不在内存中提前合并；
- 当前仓库的 `baseline_updates` 暂存在局部字典；
- 只有在：
  1. 漏洞集刷新成功；
  2. 镜像/manifest 刷新成功；
  3. 必要验证通过；
  4. 版本快照同步成功；
  5. 当前仓库事务提交成功；
  之后才把 `baseline_updates` 合并进全局 `baseline["repos"][repo]`；
- 所有仓库处理完后写 `latest_data/baseline.json` 和当前版本的 `<update_version>/baseline.json`；历史版本目录中的 `baseline.json` 不会被修改。

这意味着失败仓库的告警仍然保持 `unrecognized`，下次运行会重新处理。

---

## 5. 主流程逐步说明

### 5.1 启动阶段

```python
source_dir = Path(source_dir).resolve()
target_dir = Path(target_dir).resolve()
latest_root = target_dir / "latest_data"
version_dir = target_dir / update_version
```

检查：

- `latest_data` 必须存在；
- `source_dir/update_version` 必须存在；
- `agent` 必须是 `icode` 或 `mock`；
- `mock` 必须提供 `--mock-results`。

建立 `target_repos` 映射：

```text
latest_data/<name>-vul/payload/vulnerabilities.json 存在
  -> repo 名 = 目录名去掉 -vul
```

没有对应漏洞仓的告警仓库进入 `skipped_repos`，告警清单仍落盘。

### 5.2 仓库循环

按仓库名排序遍历：

```text
for repo in sorted(collections):
    if repo not in target_repos:
        skipped_repos.append(...)
        continue
    if only_night:
        wait_until_local_21_00_if_outside_window()
    process_repo(collection, repo_dir, ...)
```

`--only-night` 的判定只在启动新仓库前进行：本地时间 `21:00 <= t` 或 `t < 06:00` 允许启动；`06:00 <= t < 21:00` 则等待到当天 21:00。已经开始处理的仓库不会中断，会完整跑完再进入下一次判定。跳过仓库（没有对应 `*-vul`）不做等待。每次等待写入报告的 `night_waits`。

控制台在进入仓库时打印：

```text
正在处理仓库 <repo>: 共 <total> 条告警，待处理 <n> 条
(已有效 <valid>，已误报 <invalid>，未识别 <unrecognized>)
```

同时打印 Agent 三分类数量、验证结果，最后输出每仓汇总。

### 5.3 无待处理告警

如果某仓库所有告警都已 valid/invalid：

- 不调用 Agent；
- 不修改漏洞集条目；
- 仍执行镜像修复（幂等规则）和 MANIFEST 刷新；
- 仍把 `latest_data` 仓库同步到 `<version>/<repo>-vul/`，保证版本快照与最新一致；
- `verification` 记为 `skipped`，原因 `no triggered PoC refreshed in this run`；
- baseline 不变，报告记录 `already_valid` / `already_invalid` 和 `to_process=0`。

### 5.4 有待处理告警：构建 Agent 任务

任务目录：

```text
<target_dir>/<update_version>/_agent/<repo>/
```

只把该仓库**未识别**告警放入 `task.json`，包含：

```json
{
  "schema_version": 1,
  "repo": "ffmpeg",
  "update_version": "12-14",
  "tolerant": true,
  "agent": "icode",
  "repo_path": "C:\\...\\latest_data\\ffmpeg-vul",
  "source_path": "C:\\...\\latest_data\\ffmpeg-vul\\src\\ffmpeg-readonly",
  "task_dir": "C:\\...\\_agent\\ffmpeg",
  "task_path": "C:\\...\\_agent\\ffmpeg\\task.json",
  "output_path": "C:\\...\\_agent\\ffmpeg\\result.json",
  "alerts": [
    {
      "iid": "...",
      "defect_id": "...",
      "defect_name": "...",
      "file_path": "...",
      "function_name": "...",
      "line": "...",
      "description": "...",
      "source": "...",
      "source_path": "...",
      "tool": "...",
      "source_tool": "...",
      "external_id": "...",
      "result_json": "...",
      "sources": [ ... ],
      "baseline_status": "unrecognized"
    }
  ],
  "requirements": {
    "classification": ["triggered", "false_positive", "disputed"],
    "outermost_poc": true,
    "disputed_has_no_poc": true,
    "result_must_cover_all_iids": true
  }
}
```

`source_path` 查找顺序：

```text
repo/src/<repo>-readonly
repo/src
```

找不到目录时退回 `repo/src` 路径字符串，不提前报错。

### 5.5 Agent 调用

#### 5.5.1 icode 适配器

1. 在任务目录写 `task.json` 和 `prompt.md`；
2. 查找可执行文件顺序：

```text
options.icode_bin
BENCH_ICODE_BIN 环境变量
PATH 中的 icode
```

3. 构造命令：

```text
icode run -a <profile> -t prompt.md -C <task_dir> --json -q
```

可选 `-m <model>`；

4. 设置超时 `--agent-timeout`；
5. 将命令、返回码、stdout、stderr 写入任务目录 `icode.log`；
6. 要求返回码 0；
7. 读取任务目录的 `result.json`。

`prompt.md` 明确告知 Agent：

- 只处理 `task.json` 中的未识别告警；
- 必须构造最外层 PoC，不允许内部结构体/概率表/半中间输入；
- 构造 PoC 前先读取 `payload/vulnerabilities.json`、`cases.tsv`、`pocs/`，判断是否为已有问题；
- 分类只能是 triggered / duplicate / false_positive / disputed；
- duplicate 必须给出 `duplicate_of` 和 reason，且引用条目已有可用 PoC/case；
- triggered 必须提供存在的 `poc_path`；
- disputed 不提供 PoC；必须按“构造 -> 目标镜像验证 -> 自问为什么没触发 -> 修改具体字段/分支再构造”的循环穷尽尝试，禁止只造一个候选就放弃；`libavcodec/` 下可达路径的 disputed 必须给出至少 3 个互不相同的 `attempts`（存在的 `poc_path`、非空 `command`、`CLEAN/CRASH/ERROR` 结果、存在的 `log_path`、非空 `self_challenge`，且至少一项 `CLEAN`）；只有证明目标 harness 入口不可达/未编译/缺 `extradata`、`channels`、`block_align` 等时才可只给静态证据，禁止用“未构造/时间不够”直接跳过；
- 结果必须覆盖每个 iid，不能缺失、重复或出现未知 iid；
- 结果写到 `result.json`。

#### 5.5.2 mock 适配器

用于测试和 `feedback-mock` 验证：

```powershell
python main.py update ... --agent mock --mock-results <results.json>
```

`--mock-results` 支持：

```json
{
  "ffmpeg": { "results": [ ... ] },
  "imagemagick": { "results": [ ... ] }
}
```

也支持 `results` 映射或顶层数组。条目中的 `poc_path` / `patch_path` 相对 mock 文件目录、任务目录或仓库目录解析；也支持 `poc_content` / `patch_content` 由适配器写入任务目录。适配器把最终结果写入任务目录的 `result.json`，模拟真实 Agent 的落盘行为。

### 5.6 Agent 结果校验

校验规则（`agents.validate_agent_results`）：

1. 顶层必须是 JSON 对象，`results` 必须是数组；
2. 每条结果必须有 `iid`；
3. `iid` 必须属于本次待处理告警集合；
4. 不允许重复 `iid`；
5. 不允许缺少任何待处理 `iid`（严格覆盖）；
6. `classification` 只能是 `triggered` / `duplicate` / `false_positive` / `disputed`；
7. `reason` 为空时依次回退读取 `no_poc_reason`、`analysis`；`duplicate` / `false_positive` / `disputed` 最终仍为空则校验失败；
8. `triggered` 必须有存在的 `poc_path`；
9. `duplicate` 必须有 `duplicate_of`，且引用的已有条目必须已有可用 PoC/case；
10. 有 `patch_path` 时必须存在；
11. 非 triggered 的 `poc_path` 被清空（duplicate/disputed/false_positive 不带新 PoC）；duplicate 复用已有 PoC 并记为 published=duplicate；
12. `libavcodec/` 下 disputed 若携带 `attempts`，每项必须为对象，`poc_path` 和 `log_path` 必须实际存在，`command` 非空，`result` 只能是 `CLEAN`/`CRASH`/`ERROR`，`self_challenge` 非空且不能是“未触发/已尝试/仍不可达”等空话，且至少有一项 `CLEAN`；路径可达时还必须至少 3 个不同的 `poc_path`（同文件重复不算迭代），路径不可达时 reason 必须命中静态不可达证据（不可达/未编译/禁用/extradata/channels/padding/harness 等）；仍拒绝“未构造/尚未构造/未尝试/时间不够/触发路径不明确”等措辞。

任一校验失败都会触发同一 Agent 的校验失败重试：pipeline 回滚本次修改，把校验错误、上一版 `result.json` 和同一个 iCode `session_id` 交给下一次 attempt，让 Agent 修正结果；连续 `--max-agent-attempts` 次（默认 3）仍校验失败时，当前仓库才处理失败：修改回滚、baseline 不更新、告警重新保持 unrecognized。

校验失败重试与验证失败重试共用同一个仓库 Agent 和同一会话：
- 第 1 次 `icode run` 的 stdout JSON 中提取 `session_id`，保存到 `_agent/<repo>/icode.session.json`；
- 下一次 attempt 的 `task.json` 记录 `resume_session_id`，`_run_icode` 以 `icode run -s <session_id>` 恢复会话；
- 校验失败任务的 `failure.kind = "validation"`，并在 `validation_error.txt` / prompt 中明确告诉 Agent 上一次校验错误；
- 验证失败任务仍传递失败日志和 `previous_result.json`，行为与之前一致。

校验后的单条结果会保留原始 Agent 返回的全部字段（包括 `analysis`、`no_poc_reason` 等额外字段），并写入逐告警分析文件。

### 5.6.1 Agent 分析结果保留

除原始 `_agent/<repo>/result.json` 外，每个仓库写出：

```text
<target_dir>/<update_version>/_analysis/<repo>.json
<target_dir>/<update_version>/_analysis/summary.md
```

`_analysis/<repo>.json` 的每条告警记录包含：

```json
{
  "iid": "...",
  "alert": { "defect_id": "...", "file_path": "...", "function_name": "...", "line": "..." },
  "processed_this_run": true,
  "classification": "triggered | disputed | false_positive",
  "status": "valid | invalid",
  "has_poc": true,
  "poc": "pocs/.../poc",
  "poc_source": "Agent 提供的原始 PoC 路径",
  "reason": "触发方式或无法构造 PoC / 判误报的明确原因",
  "published": "added | updated | duplicate | none",
  "entry_id": "...",
  "agent_result": { "...": "Agent 返回的完整原始对象" },
  "agent_task_path": ".../task.json",
  "agent_result_path": ".../result.json"
}
```

- 本次跳过的历史结论条目也会列出（`processed_this_run=false`），保留 baseline 中的 `classification`、`has_poc`、`poc`、`reason`；
- 分析文件在验证前先写 `status=processing`，验证成功改 `ok`；验证失败回滚后仍保留并写 `status=failed` 与 `error`；
- `_analysis/summary.md` 按“已生成 PoC / 无 PoC disputed / 无 PoC false_positive / 已有结论跳过”分组列出每条告警和原因；
- 更新报告每个仓库的 `analysis` 字段包含路径、计数和逐告警摘要（`iid`、位置、分类、`has_poc`、`poc`、`reason`）。

### 5.7 有效/无效判定

```python
valid = classification in ("triggered", "duplicate") or (classification == "disputed" and tolerant)
```

- `triggered`：总是有效；
- `disputed`：tolerant 有效；no-tolerant 无效；
- `false_positive`：总是无效。

无效告警只写 baseline `status=invalid`，不修改漏洞集。

### 5.8 刷新有效告警

在 `FileTransaction` 保护下执行。

#### 5.8.1 生成 local_id

```text
local_id = safe_id(result.local_id or "upd-" + iid[:16])
```

要求匹配 `^[A-Za-z0-9._-]+$`，防止路径穿越。

#### 5.8.2 triggered 条目

1. 用 `repository.build_entry` 构造条目；
2. `upsert_catalog_entry`：
   - 按 `origin.iid` 或 `id` 匹配：替换（updated）；
   - 若同 sink/flaw 位置已存在其他条目：不追加新条目；
     - 若已有条目已有可用的 PoC 文件和 cases.tsv 行：跳过（duplicate）；
     - 若已有条目缺 PoC/case（历史 verification 条目常见）：复用已有 `entry_id` 补写 PoC/patch/case 并更新该条目（updated，同时计入 duplicates_supplemented）；
   - 否则追加（added）；
3. 新条目及补写 PoC 的条目继续执行：
   - 复制 PoC 到：

     ```text
     payload/pocs/<local_id>/poc
     ```

   - 如果 Agent 提供 `patch_path`：
     - 有 `fix_commit`：复制到 `payload/patches/<fix_commit>.patch`；
     - 否则：复制到 `payload/patches/<原文件名>`；
     - 更新 `payload/patch-index.json`（文件存在时）；
   - 更新条目中的 `origin.poc`、`origin.has_poc`、`patch`；
   - 写入 `payload/cases.tsv`：

     ```text
     localId  decoder  sanitizer  alert  expect_frame  poc  patch  fix_commit
     ```

     - 同 localId 行存在则替换，不存在则追加；
     - 保留注释头；
     - 字段中 tab/换行替换为空格；
   - 反向再次 upsert 条目，确保 catalog 与写入的 PoC/补丁路径一致。

#### 5.8.3 disputed 条目（仅 tolerant 有效）

1. 不复制 PoC，不写 cases 行；
2. 构造条目，`locations` 使用告警字段（或 Agent 提供的 `entry.locations`）；
3. `origin` 中标注：

```json
{
  "classification": "disputed",
  "verification_status": "disputed",
  "tolerant": true,
  "verified": false,
  "disputed": true,
  "tolerant_valid": true,
  "has_poc": false,
  "poc": "",
  "disputed_note": "No PoC; kept as disputed under tolerant policy."
}
```

4. upsert 到 `vulnerabilities.json`（重复位置跳过并计入 duplicates）。

#### 5.8.4 写入 catalog

只有发生了 catalog 修改（`catalog_changed=True`）才通过事务写回 `payload/vulnerabilities.json`；写回前事务已经备份原文件。

### 5.9 镜像与 MANIFEST 刷新

#### 5.9.1 镜像修复规则（FFmpeg 兼容）

`repository.repair_image` 检查：

```text
image/Dockerfile
scripts/lib.sh
scripts/build.sh
```

`image/Dockerfile`：

- 如果已经包含 `libass-dev`：不修改；
- 如果包含旧的包列表结尾：

  ```text
  libtool make binutils diffutils file patch ca-certificates xz-utils; \
  ```

  替换为包含以下可选组件的安装块：

  ```text
  libass-dev libzmq3-dev flite1-dev ladspa-sdk ocl-icd-opencl-dev
  opencl-headers pocl-opencl-icd libssh-dev
  libcrystalhd-dev（可选，安装失败不阻塞）
  ```

`scripts/lib.sh`：

- 把旧 configure：

  ```text
  --disable-network --disable-avdevice --disable-postproc --disable-avfilter
  ```

  替换为：

  ```text
  --enable-avdevice --enable-avfilter --enable-network --enable-postproc --enable-avresample
  ```

- 若存在 `extra=""` 且没有 `--enable-libass`，在 `./configure --cc=clang` 前插入可选库探测：

  ```text
  ass / zmq / flite / ladspa / OpenCL / libssh
  ```

`scripts/build.sh`：

- 若旧 plain configure 块存在且没有 `--enable-avfilter`，补充同样的可选库探测与 enable 参数。

此外，`repair_image` 会同步 Dockerfile 中随 payload 变化的硬编码数量断言：

```text
test "$(ls /payload/patches/*.patch | wc -l)" = N
test "$(ls -d /payload/pocs/*/poc | wc -l)" = N
test "$(awk -F'\t' '!/^#/ && NF >= 8' /payload/cases.tsv | wc -l)" = N
test "$(ls /out | wc -l)" = N       # 仅 FFmpeg（lib.sh 按 sanitizer+decoder 生成 repro）
```

数量从更新后的 `payload/patches`、`payload/pocs`、`payload/cases.tsv` 动态计算，避免刷新漏洞集后镜像构建被旧计数断言阻塞。

每个文件修改前都通过事务备份；无法识别的块记入 `skipped`，不强行改写。没有 Dockerfile 也没有 lib.sh 的仓库返回 `applicable=False`。

#### 5.9.2 MANIFEST 刷新

只刷新 `MANIFEST.md` 中**已有行**，不新增行：

- 匹配行格式：

  ```text
  | `文件` | 字节 | `sha256` |
  ```

  如果对应文件存在，计算最新字节数和 SHA256，变化时替换该行；

- 匹配总数行：

  ```text
  | 源码目录之外的现有文件 | N 个 | 总字节数 |
  ```

  重新计算除 `.git` 和 `src/` 之外的文件数量与总字节数（排除 MANIFEST 自身），变化时替换。

### 5.10 验证阶段

#### 5.10.1 触发条件

仅当本次有新刷新/更新的 triggered 条目（`published_changed=True`）时运行验证。只有 disputed 条目时没有新 PoC，验证记为 skipped。

#### 5.10.2 镜像内脚本约定

仓库必须提供 `image/Dockerfile`，镜像内必须有：

```text
verify.sh 或 verify-all.sh     verify-all
verify-one-by-one.sh           verify-one-by-one（仅带 patch 的条目）
```

脚本通常位于 `/opt/ffdt` 或 `/opt/imdt`，并在镜像 `PATH` 中。程序不直接在宿主机运行验证脚本。

验证脚本必须区分 `CLEAN` / `CRASH` / `ERROR`：

- `verify-one.sh` 必须从 `run_poc` 的真实输出读取状态（`CLEAN`/`CRASH`/`ERROR`），没有 `RESULT` 输出时置 `status=ERROR` 并 `exit 2`；`RESULT` 行固定为 `RESULT\t<ID>\t<pass>\t<alert>\t<status>`；
- `verify.sh` 分别解析并计数 `clean`/`crash`/`error`，日志汇总 `clean=X crash=Y error=Z`，JSON 报告包含 `clean/crash/error`；仅当 `clean=0` 且 `error=0` 时通过；
- `verify-one-by-one.sh` 只验证 `cases.tsv` 中 patch 非空的条目（新增 triggered 条目不必提供 patch，由 verify-all 覆盖），分别计数 `pass`/`fail`/`error`，日志汇总 `pass=X fail=Y error=Z`，JSON 报告包含 `pass/fail/error`；仅当 `fail=0` 且 `error=0` 时通过；
- `repository.repair_image` 会把旧版三个脚本自动修复为该约定（幂等），包括让 `verify-one-by-one.sh` 跳过空 patch 行，避免构建失败、PoC 路径不可达或 decoder 符号缺失被误计为 `CRASH`；
- `verification.failed_case_ids` 同时解析 `CLEAN <id>`、`FAIL <id>`、`ERROR <id>` 及报告中的 `pass`/`status` 字段。

#### 5.10.3 Docker 镜像构建与容器执行

```text
docker build -f <repo>/image/Dockerfile -t bench-data-evo-verify-<repo>:<version>-<hash> <repo>
docker run --rm --name bench-verify-<script>-<random> \
  [-v <report_dir>:/reports] [-security-opt seccomp=unconfined] <image> \
  bash -lc '<script> --report /reports'
```

- 镜像标签包含仓库路径哈希，避免不同 target 目录冲突；
- Dockerfile 含 `seccomp=unconfined` 时自动添加 `--security-opt seccomp=unconfined`（ImageMagick MSan 需要）；
- 容器将宿主机 `<report_dir>` 挂载到容器 `/reports`，验证脚本把 JSON 报告写到那里；
- Docker 不可用、镜像构建失败、容器超时或返回非 0 都视为验证失败；
- 日志包含完整命令、返回码、耗时、stdout、stderr；命令以可读形式写入日志。

#### 5.10.4 报告与日志

```text
<target_dir>/<update_version>/_reports/<repo>/
  docker-build.log
  verify-all.log
  verify-one-by-one.log
  verify.json
  verify-one-by-one.json
```

更新报告中的 `verification` 记录：

```json
{
  "status": "pass",
  "runner": "docker",
  "docker_version": "29.9.2",
  "image": "bench-data-evo-verify-ffmpeg:12-14-xxxxxxxx",
  "image_build": { "status": "pass", "image": "...", "log": "..." },
  "verify_all": { "status": "pass", "runner": "docker", "script": "verify.sh", "log": "..." },
  "verify_one_by_one": { "status": "pass", "runner": "docker", "script": "verify-one-by-one.sh", "log": "..." },
  "passed": true
}
```

#### 5.10.5 单一 Agent 的镜像修复与重试循环

同一个仓库 Agent 既负责构造 PoC，也负责镜像/构建环境修复。PoC 必须在目标仓库 Docker 镜像内触发；pipeline 每次把 Agent 结果写入仓库、执行固定规则修复，然后运行 `docker build` 和容器内验证。

```text
第 1 次：调用仓库 Agent
   ├─ 调用/结果校验失败：
   │    -> txn.restore() 回滚本次全部修改
   │    -> 保存上一版 result、校验错误、resume_session_id 到 attempt-N/
   │    -> 用同一个 Agent 会话重试（修正 result.json、attempts、self_challenge、理由等）
   │    -> 最多 --max-agent-attempts 次（默认 3）；耗尽才判当前仓库失败
   └─ 校验通过：写入结果 -> docker build + 容器验证
        ├─ 通过：提交并同步快照
        ├─ 失败且不是依赖下载失败：
        │    -> txn.restore() 回滚本次全部修改
        │    -> 保存上次 result、失败日志和 resume_session_id 到 attempt-N/
        │    -> 用同一个 Agent 会话重试：可修 image/ 和 scripts/，也可修正 PoC/分类
        │    -> 若 Agent 既未改 image/ 和 scripts/，结果指纹也未变化，立即停止并复用上轮验证结果逐条降级
        │    -> 重试耗尽仍失败：按 verify-all 的 CLEAN / verify-one-by-one 的 FAIL 提取失败条目，保留通过验证的 triggered PoC，仅把失败条目降级为 disputed（疑似）
        └─ 依赖下载失败：按已有规则降级
```

重试记录保存在 `summary.agent_attempts`：

```json
[
  {
    "attempt": 1,
    "task_path": ".../_agent/ffmpeg/task.json",
    "result_path": ".../_agent/ffmpeg/result.json",
    "image_changes": [],
    "status": "failed",
    "failure": { "status": "fail", "error": "..." }
  },
  {
    "attempt": 2,
    "task_path": ".../_agent/ffmpeg/attempt-2/task.json",
    "result_path": ".../_agent/ffmpeg/attempt-2/result.json",
    "image_changes": ["image/Dockerfile"],
    "status": "pass"
  }
]
```

每次 Agent 调用前后计算 `image/`、`scripts/` 文件哈希，记录实际变更；校验 `payload/vulnerabilities.json`、`payload/cases.tsv` 和 `scripts/verify*.sh` 未被修改。

#### 5.10.6 失败与逐条降级

Docker 不可用、镜像构建失败、任一验证容器返回非 0、超时或缺失，且同一 Agent 在最大尝试次数内无法修复时，按逐条降级处理（`fallback=partial_salvage`）：

1. `verification.failed_case_ids()` 从 verify-all/verify-one-by-one 日志和 JSON 报告提取失败条目：
   - verify-all 的 `CLEAN <localId>` 或报告中 `pass=true` 的 case；
   - verify-one-by-one 的 `FAIL <localId>` 或报告中 `pass=false` 的 case；
2. 只把本次新增/补写的 triggered 条目中对应失败 localId 的条目降级为 disputed（疑似）；
3. 其余通过验证的 triggered 条目保留，PoC/case 正常写入；
4. 若无法解析逐条失败，则保守降级本次全部新增/补写 triggered 条目；
5. 若失败 localId 对应已有条目或无法映射到本次 triggered 条目，说明无法通过逐条降级修复，仍按原逻辑整仓回滚并记为失败；
6. 逐条降级同样会先 `txn.restore()` 再按降级后的结果重新写入，只保留最终有效内容；
7. `verification` 记录仍为 `status=fail`，但包含 `fallback`、`downgraded_to_disputed`、`kept_triggered`、`failed_case_ids`、`downgrade_reason`。

降级条目在 tolerant 下 `valid`（写入 disputed 无 PoC 条目），no-tolerant 下 `invalid`（不写入漏洞集）；baseline 记录 `downgraded_from=triggered` 和 `downgrade_reason`，分析保留原始 Agent 结果和 `poc_source`。

只有无法逐条降级修复的情况才整仓失败：抛出 `BenchError` 并 `txn.restore()`，不写 baseline、不同步版本快照，其他仓库继续处理，最终报告记录 `status=failed`，CLI 返回码为 1。

### 5.11 版本快照同步

验证通过后，执行：

```text
latest_data/<repo>-vul  ->  <target_dir>/<update_version>/<repo>-vul
```

实现使用临时目录复制后替换目标目录，避免复制中途破坏旧快照：

```text
copytree(latest_repo, temp)
remove(destination) if exists
temp.rename(destination)
```

### 5.12 报告与基线落盘

所有仓库处理完后：

1. 写 `<target_dir>/latest_data/baseline.json`；
2. 写 `<target_dir>/<update_version>/baseline.json`；
3. 写 `<target_dir>/<update_version>/_update-report.json`；
4. 可选写 `--output` 指定路径；
5. 控制台输出每仓汇总。

---

## 6. 更新报告结构

`_update-report.json`：

```json
{
  "schema_version": 1,
  "source_dir": "C:\\...\\feedback-mock",
  "update_version": "12-14",
  "target_dir": "C:\\...\\vul",
  "tolerant": true,
  "agent": "mock",
  "generated_at": "...",
  "repos": [
    {
      "repo": "ffmpeg",
      "status": "ok",
      "started_at": "2026-12-17T00:00:00+08:00",
      "finished_at": "2026-12-17T00:01:30+08:00",
      "duration_seconds": 90.123,
      "total_alerts": 3,
      "raw_alert_count": 3,
      "already_valid": 0,
      "already_invalid": 0,
      "unrecognized": 3,
      "to_process": 3,
      "tolerant": true,
      "agent_results": {
        "triggered": 1,
        "false_positive": 1,
        "disputed": 1
      },
      "analysis": {
        "path": "...\\_analysis\\ffmpeg.json",
        "status": "ok",
        "summary": {
          "total": 3,
          "processed_this_run": 3,
          "triggered": 1,
          "poc_available": 1,
          "disputed_no_poc": 1,
          "false_positive": 1,
          "already_concluded": 0
        },
        "alerts": [
          {
            "iid": "...",
            "file_path": "libavcodec/alsdec.c",
            "line": "1404",
            "classification": "triggered",
            "has_poc": true,
            "poc": "pocs/.../poc",
            "reason": "outermost PoC reproduces the overflow"
          }
        ]
      },
      "valid_count": 2,
      "invalid_count": 1,
      "baseline_updated": 3,
      "published": {
        "entries_added": 2,
        "entries_updated": 0,
        "entries_total": 2,
        "pocs_written": 1,
        "cases_written": 1,
        "disputed_entries": 1,
        "duplicates": 0,
        "duplicate_ids": []
      },
      "verification": {
        "status": "pass",
        "passed": true,
        "verify_all": {
          "status": "pass",
          "returncode": 0,
          "log": "...",
          "report": { "path": "...", "pass": 0, "fail": 1, "results": 0 }
        },
        "verify_one_by_one": {
          "status": "pass",
          "returncode": 0,
          "log": "...",
          "report": { "path": "...", "pass": 1, "fail": 0, "results": 0 }
        }
      },
      "image": {
        "applicable": true,
        "changed": ["image/Dockerfile", "scripts/lib.sh"],
        "skipped": []
      },
      "manifest_changed": true,
      "version_snapshot": "C:\\...\\vul\\12-14\\ffmpeg-vul"
    }
  ],
  "skipped_repos": [
    {
      "repo": "openssl",
      "alerts": 4,
      "reason": "no matching *-vul repo under target_dir/latest_data"
    }
  ],
  "errors": []
}
```

控制台汇总示例：

```text
=== 更新结果 ===
ffmpeg: 总告警 3，待处理 3，有效 2，无效 1，刷新条目 2 (新增 2，更新 0，争议标记 1)，PoC 1，验证 pass
imagemagick: 总告警 3，待处理 3，有效 2，无效 1，刷新条目 2 (新增 2，更新 0，争议标记 1)，PoC 1，验证 pass
openssl: 跳过（target latest_data 中没有对应漏洞仓）
```

---

## 7. 漏洞条目格式

### 7.1 triggered 条目

```json
{
  "id": "upd-e875fcdb2ce6627f",
  "type": {
    "crash_type": "UndefinedBehaviorSanitizer: signed integer overflow"
  },
  "locations": {
    "flaws": [
      {
        "file": "libavcodec/alsdec.c",
        "line": 1404,
        "function": "multiply",
        "cwe": { "id": "CWE-190", "name": "Integer Overflow or Wraparound", "type": "base" },
        "cwd": { "id": "CWD-1296", "name": "整数溢出", "source": "tool" }
      }
    ],
    "sink": { "...": "同上或 Agent 提供" }
  },
  "code_snippet": { "before": "", "after": "", "fix_summary": "" },
  "description": "Integer overflow in multiply",
  "patch": "patches/111111111111...patch",
  "origin": {
    "kind": "post-baseline-version-update",
    "iid": "e875...",
    "update_version": "12-14",
    "status": "valid",
    "classification": "triggered",
    "verification_status": "triggered",
    "tolerant": true,
    "verified": true,
    "disputed": false,
    "tolerant_valid": false,
    "has_poc": true,
    "poc": "pocs/upd-e875.../poc",
    "reason": "outermost PoC reproduces the overflow",
    "alert": { "...": "原始告警字段" },
    "case": {
      "decoder": "als",
      "sanitizer": "undefined",
      "alert": "runtime error: signed integer overflow",
      "expect_frame": "multiply"
    },
    "patch": "patches/111111111111...patch",
    "fix_commit": "111111111111..."
  }
}
```

### 7.2 disputed 条目（tolerant 保留）

```json
{
  "id": "upd-...",
  "type": { "crash_type": "整数溢出" },
  "locations": { "flaws": [ ... ], "sink": { ... } },
  "code_snippet": { "before": "", "after": "", "fix_summary": "" },
  "description": "...",
  "patch": "",
  "origin": {
    "kind": "post-baseline-version-update",
    "iid": "...",
    "update_version": "12-14",
    "status": "valid",
    "classification": "disputed",
    "verification_status": "disputed",
    "tolerant": true,
    "verified": false,
    "disputed": true,
    "tolerant_valid": true,
    "has_poc": false,
    "poc": "",
    "reason": "missing real sample; kept under tolerant policy",
    "alert": { ... },
    "disputed_note": "No PoC; kept as disputed under tolerant policy."
  }
}
```

字段设计目的：既让下游知道这条在 tolerant 策略下被视为有效，也能明确识别它**没有 PoC、未经动态验证、是争议条目**。

### 7.3 与 catalog 既有条目的去重

`upsert_catalog_entry` 顺序：

1. 任何已有条目的 `origin.iid` 等于新 iid，或 `id` 等于新 local_id：替换；
2. 任何已有条目的 sink/flaw 位置 `(file, line, function)` 与新条目 sink 相同：不追加新 vulnerability；若已有条目已有 PoC 文件和 cases.tsv 行则跳过（duplicate），否则对 triggered 结果复用已有 entry_id 补写 PoC/patch/case 并更新原条目（published=updated）；
3. 否则追加。

这保证同一位置不会因重复运行或历史无 origin 条目而重复入库。

---

## 8. 错误处理与事务

### 8.1 FileTransaction

对每个仓库维护一个事务对象，跟踪所有被修改文件的原内容：

```text
backup(path):
  - 文件存在：保存原字节
  - 文件不存在：记录“原不存在”
write_text / write_json / copy_file 前自动 backup
restore():
  - 原存在：写回原字节
  - 原不存在：删除新文件
commit():
  - 清空备份
```

覆盖文件：

```text
payload/vulnerabilities.json
payload/cases.tsv
payload/patch-index.json（存在时）
payload/pocs/<local_id>/poc（新文件）
payload/patches/...（新文件）
image/Dockerfile
scripts/lib.sh
scripts/build.sh
MANIFEST.md
```

### 8.2 失败类型与行为

| 失败点 | 行为 |
|---|---|
| `collect_alerts` 字段缺失 | 启动阶段抛出 `BenchError`，CLI 返回 2 |
| Agent 执行失败/超时 | 回滚后用同一 iCode 会话重试（如果拿到了 session_id），最多 `--max-agent-attempts` 次；耗尽后当前仓库失败，事务无修改，baseline 不更新 |
| Agent 结果缺 iid/重复/未知/非法分类/缺 PoC/违反 disputed 规则 | 回滚并把校验错误、上一版结果和 session_id 交给同一 Agent 重试，最多 `--max-agent-attempts` 次；耗尽后当前仓库失败，baseline 不更新 |
| 漏洞仓缺少 `payload/vulnerabilities.json` | 在 `find_target_repos` 阶段不会进入目标仓；告警仓被跳过 |
| Docker 不可用、镜像构建失败、verify-all / verify-one-by-one 容器失败/超时/缺失，且 Agent 重试耗尽 | 逐条降级：从 `CLEAN` / `FAIL` 日志或报告提取失败条目，保留通过验证的 triggered PoC，仅失败条目降级为 disputed/疑似（tolerant valid、no-tolerant invalid）；若无法解析逐条失败则降级本次全部 triggered；若失败条目无法映射到本次可降级条目，才整仓回滚、baseline 不更新、版本快照不更新、记录 failed、CLI 返回 1 |
| 镜像构建失败且识别为依赖下载/网络错误（curl/SSL/DNS/连接超时/apt 下载失败） | 不回滚整个仓库；本次全部 triggered 条目降级为 disputed/no-PoC，tolerant 下 valid、no-tolerant 下 invalid；不写入 PoC 和 cases.tsv；baseline 记录 `downgraded_from=triggered`、`downgrade_reason`，分析保留原始 `poc_source` 与 `agent_result` |
| 版本快照复制失败 | 事务回滚 latest 修改，baseline 不更新；Windows 下会先去掉只读 `.git` 文件属性再删除旧快照，并清理遗留 `.tmp-*` 目录 |
| 单个仓库失败 | 继续处理其他仓库；最终报告记录 `errors`，CLI 返回 1 |

### 8.3 幂等性

- baseline 以 iid 为键记录 valid/invalid，重复运行跳过已结论告警；
- catalog upsert 按 iid/id/位置去重；
- cases.tsv 按 localId 替换/追加，不重复；
- PoC/补丁目标路径固定，重复写入覆盖；
- 镜像修复规则检查已修复标记（`libass-dev`、`--enable-avfilter` 等），幂等；
- MANIFEST 只替换变化的行；
- 版本快照用临时目录复制后替换，不残留旧内容。

---

## 9. 安全边界

- `local_id`、`fix_commit`、patch 文件名、repo 名用于路径前均通过 `safe_id` 校验，只允许 `[A-Za-z0-9._-]`，阻止路径穿越；
- 不执行告警中的任何命令或代码；Agent 生成的文件只是数据；
- 验证脚本来自目标漏洞仓本身，属于受信仓库内容，程序按约定以 bash 执行；
- 不修改输入 `source_dir`；
- 不自动 `git commit` / `push`。

---

## 10. CLI 与操作示例

```powershell
# 正式流程：iCode Agent + tolerant
python main.py update `
  --source-dir feedback `
  --update-version 12-14 `
  --target-dir vul `
  --tolerant `
  --agent icode

# no-tolerant
python main.py update `
  --source-dir feedback `
  --update-version 12-14 `
  --target-dir vul `
  --no-tolerant `
  --agent icode

# feedback-mock 确定性验证
python main.py update `
  --source-dir feedback-mock `
  --update-version 12-14 `
  --target-dir <临时 target> `
  --tolerant `
  --agent mock `
  --mock-results <mock-results.json>
```

CLI 返回码：

```text
0  全部仓库处理成功
1  部分仓库失败（报告 errors 非空）
2  参数/输入/启动级错误
```

---

## 11. feedback-mock 验证结果

测试命令：

```powershell
python -m unittest discover -s tests -v
```

当前 14 个测试全部通过，使用本机 Docker daemon 实际执行 `docker build` 和 `docker run`，覆盖：

1. **告警收集与落盘**：`feedback-mock/12-14` 收集到 ffmpeg 3 条、imagemagick 3 条、openssl 4 条；source 解析为绝对路径（保留 `:md5`）；每个仓 `_alerts/<repo>.json` 落盘；openssl 进入 skipped_repos；mock target 的镜像构建和容器验证成功。
2. **tolerant 完整流程**：mock target 两个仓库注入 mock Agent 结果：
   - ffmpeg：triggered 1 + disputed 1 + false_positive 1 -> valid 2 / invalid 1；
   - imagemagick：同样 valid 2 / invalid 1；
   - 验证漏洞条目、PoC、cases、disputed 标注、镜像修复、MANIFEST 刷新、验证日志/报告、版本快照、baseline、最终告警清单；
   - 第二次运行 `to_process=0`，不重复入库。
3. **no-tolerant**：disputed 判为 invalid，不写入 vulnerabilities.json，baseline 记录 invalid，下次不再处理。
4. **验证失败逐条降级**：verify-one-by-one/verify-all 失败且重试耗尽后，保留通过验证的 triggered PoC，仅将失败条目降级为 disputed/疑似；tolerant 下 valid、no-tolerant 下 invalid；无逐条失败证据时保守降级本次全部 triggered；保留的 PoC/case 和降级原因写入 catalog、baseline、analysis 与版本快照。
5. **Agent 结果缺 iid**：当前仓库失败且无修改。
6. **CLI 参数校验**：必须二选一 tolerant/no-tolerant。

---

## 12. 当前实现边界与后续可扩展点

1. **镜像修复是规则式 + 同一仓库 Agent 重试兜底**：固定规则处理已知的 FFmpeg Dockerfile/lib.sh/build.sh 修复；构建/验证失败后同一个 Agent 可分析日志并修改 `image/`、`scripts/`，也可修正 PoC 或分类，但不允许修改源码、payload 或削弱验证脚本。
2. **Agent 输出 PoC/补丁由外部能力决定**：程序校验 PoC 存在、目标和验证脚本通过；无法程序化证明“最外层”，这依赖 prompt 约束和 Agent 执行质量。
3. **verify-one-by-one 只校验带 patch 的条目**：新增 triggered 条目不需要 patch，只由 verify-all 校验 PoC 在目标镜像内触发；带 patch 的既有条目仍逐条应用补丁验证，以确认补丁能消除对应触发。
4. **版本快照复制整个仓库**：包含源码副本，仓库大时耗时/占用磁盘；这是为满足 latest_data 与 update_version 都完整一致的直接实现。
5. **`render` 类工具没有对应仓库**：当前按 `skipped_repos` 记录并保留告警清单，不中断其他仓库。
6. **patch-index 格式**：只更新已存在的 `payload/patch-index.json`，不凭空创建缺失文件。
7. **iCode 接入**：通过 headless `icode run` 执行，需要本机可用的 icode 配置和模型；测试使用 mock 适配器覆盖流程逻辑。
