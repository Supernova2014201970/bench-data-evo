# 基线结果台账（baseline）

本项目只保留**按版本更新漏洞集**这一条链路。基线不再表示源码 commit，而是每条告警在各版本中的**处理结论台账**，用于保证“已有结论不重复处理”，并由程序在每次刷新后更新。

## 1. 基线标识 iid

基线身份只取以下三个字段（来自工具 `result.json` 的 `defect_list`）：

```json
{
  "file_path": "libavcodec/diracdec.c",
  "function_name": "global_mv",
  "line": "1392"
}
```

规范化后按固定顺序计算：

```text
iid = sha256(json([file_path, function_name, line]))[:32]
```

- `defect_id` 不参与基线身份匹配；
- `file_path` 统一把反斜杠转换为 `/`；
- `line` 统一转成字符串并去空白；
- 同一个仓库内 iid 唯一；跨工具出现相同 iid 时合并为同一条告警，所有来源保留在 `sources` 中。

## 2. 台账文件

```text
<target_dir>/latest_data/baseline.json            最新持久台账（跨版本复用）
<target_dir>/<update_version>/baseline.json      本次版本完成后的台账快照（历史版本保持不变）
```

结构：

```json
{
  "schema_version": 1,
  "repos": {
    "ffmpeg": {
      "<iid>": {
        "iid": "<iid>",
        "repo": "ffmpeg",
        "alert": {
          "defect_id": "CWD-1296",
          "defect_name": "整数溢出",
          "file_path": "libavcodec/alsdec.c",
          "function_name": "multiply",
          "line": "1404",
          "source": "C:\\...\\report.json:md5",
          "tool": "codeinsight_raw_20261214",
          "source_tool": "codeinsight",
          "result_json": "C:\\...\\result.json"
        },
        "classification": "triggered | false_positive | disputed",
        "status": "valid | invalid",
        "tolerant": true,
        "reason": "Agent 给出的分类原因",
        "update_version": "12-14",
        "updated_at": "2026-12-16T...+08:00",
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

## 3. 三种状态

| 台账状态 | 含义 | 下次是否处理 |
|---|---|---|
| 无记录（`unrecognized`） | 从未得到最终结论 | 是 |
| `status = valid` | 有效（triggered，或 tolerant 下的 disputed） | 否 |
| `status = invalid` | 无效（false_positive，或 no-tolerant 下的 disputed） | 否 |

`classification` 保留 Agent 的原始三分类；`status` 是套用 tolerant/no-tolerant 策略后的最终有效/无效结论。  
告警清单 `<version>/_alerts/<repo>.json` 的每条告警会同步写入：

```text
baseline_status: valid | invalid | unrecognized
baseline_classification: triggered | false_positive | disputed（若有结论）
```

## 4. 更新时机

- Agent 返回结果并映射成有效/无效结论后，先在内存中暂存；
- 当前仓库完成漏洞集刷新、镜像/manifest 调整、`verify-all` / `verify-one-by-one` 验证，并同步版本快照后，才合并进 baseline；
- 任一环节失败会回滚当前仓库的文件修改，且不写入该仓库的 baseline 记录，下次运行仍会重新处理这些告警。
