# LastLogon DFIR 架构与开发文档

> 适用版本：`LastLogon` v3.x（DFIR 演进路线）｜目标平台：`.NET 10`（核心引擎与 CLI 跨平台，采集器与 WPF 界面面向 Windows x64）｜项目许可证：`GPL-3.0-or-later`

---

## 1. 目标定位与取证红线

本架构将 `LastLogon` 从“在线 SMB/RPC 实时状态扫描器”演进为**证据驱动的 Windows 登录取证与应急响应（DFIR）工具**，同时保留面向一线支持人员的快速排查入口。

设计必须守住四条取证红线：

1. **采集与分析彻底解耦**：所有解析、关联、过滤和导出都只针对本地只读**证据包（Evidence Bundle）**执行，不再边查边碰目标活机。
2. **零活体干扰**：废除通过打开远程 `NTUSER.DAT` 触发 `ERROR_SHARING_VIOLATION` 猜在线的做法，避免修改访问状态或引发登录瞬间锁档。
3. **证据链可核验**：原始 `.evtx` 与注册表 Hive 落地即生成 SHA-256 清单（`manifest.json`），分析产出的每条时间线记录都能追溯到源文件、哈希与原始 `EventRecordID`。
4. **默认对抗假设**：假定目标机日志可能被清除、单条记录可能被外科手术式删除、时钟可能被拨动，完整性检测作为一等公民置顶呈现。

---

## 2. 同类开源项目调研与选型（先调研、后设计）

`LastLogon` 采用 `GPL-3.0-or-later` 许可，所有直接依赖的库必须具备明确且与 GPLv3 兼容的许可证（如 MIT、Apache-2.0、GPL-3.0），优先选择维护活跃、原生支持 `.NET 10` 的组件。

| 能力域 | 调研项目（GitHub） | 许可证 / GPLv3 兼容 | 维护状态与实现思路 | 依赖与已知问题 | 本项目决策 |
|---|---|---|---|---|---|
| **离线 `.evtx` 解析** | [EricZimmerman/evtx](https://github.com/EricZimmerman/evtx)（NuGet: [`evtx`](https://www.nuget.org/packages/evtx)） | MIT（兼容）；**但其传递依赖 `ServiceStack.Text` 采用 ServiceStack 自有许可（有限、不可转让、可被撤销），与 GPLv3 不兼容**，见 README「Licence of the optional libraries」。分发含该依赖的二进制前须复核；**实测：移除 `ServiceStack.Text.dll` 后任何 `.evtx` 记录都无法解析（测得 61,000 多条全部失败），所以不能只把它从输出中剔除**。 | 极活跃（2026.11.0，官方推荐 `.NET 10`）。按 `MS-EVEN6` BinXml 规格纯 C# 离线解析，已与 Rust `evtx` 交叉校验，支持损坏块跳过与 WEF 转发日志。 | 无原生 DLL 依赖，跨平台可用；`--vss` 与活日志原始读取仅限 Windows。损坏块被**静默**跳过，须由 `EvtxFileChecks` 补查。 | **直接采用**其 `evtx` 库作为核心离线解析器（可选构建，`-p:UseEzEvtx=true`）；**发布的可执行文件不含它**（许可原因，已决定），改由 `Get-WinEvent` 先把 `.evtx` 转成 XML（README 有说明）。 |
| **离线 `.evtx` 参照** | [omerbenamram/evtx](https://github.com/omerbenamram/evtx) | MIT（兼容） | Rust 经典参考实现，被 `EricZimmerman/evtx` 作为校验基准。 | 跨语言 FFI 引入额外构建与分发成本。 | **不直接引入**；遇到 BinXml 边缘解析差异时作为规范参照。 |
| **离线注册表解析** | [EricZimmerman/Registry](https://github.com/EricZimmerman/Registry)（NuGet: [`Registry`](https://www.nuget.org/packages/Registry/1.5.2)） | MIT（兼容） | 活跃（2026 年持续更新，配套 [RECmd](https://github.com/EricZimmerman/RECmd) 已支持 `.NET 10`）。支持 `.LOG1`/`.LOG2` 事务日志重放、已删除键值恢复与损坏 Hive 容错。 | 仅需 `netstandard2.0` 兼容环境；需调用 `ProcessTransactionLogs` 才能避免脏 Hive 漏读最新键值。 | **直接采用**，用于离线解析 `SOFTWARE\...\ProfileList`，彻底替代 SMB ACL 猜测。 |
| **篡改检测与规则思想** | [WithSecureOpenSource/chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | GPL-3.0（兼容） | 活跃（Rust）。除 Sigma 规则外，内置 `analyse gaps` 检测单通道内 `EventRecordID` 断层与异常静默时间窗，专门捕获绕过 [Event 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102) 的单条记录删除。 | Rust 二进制，不作为 C# 库依赖。 | **借鉴其 `RecordID` 断层 + 静默时间窗检测算法**，用纯 C# 独立实现为 `Integrity` 模块。 |
| **跨主机登录关联** | [JPCERTCC/LogonTracer](https://github.com/jpcertcc/logontracer) | 开源（Python + Neo4j） | 活跃。将 `4624`/`4625`/`4768`/`4769`/`4776` 等事件建模为「主机/IP ↔ 账号」关系图，用于发现横向移动与爆破。 | 强依赖 Python 与 Neo4j 数据库，部署过重。 | **借鉴其图关联数据模型**，在 C# 内存里做轻量邻接表关联并导出 JSONL/Graph，不引入数据库。 |
| **锁定文件 / VSS 采集** | [alphaleonis/AlphaVSS](https://github.com/alphaleonis/alphavss) | Apache-2.0（兼容） | 托管封装 Windows VSS COM 接口。 | **高风险**：约 7 年未大版本更新，仍停留在 `.NET Core 3.1` + `C++/CLI`，与单文件发布冲突严重。 | **明确弃用**；VSS/原始卷能力通过接口隔离，Phase 2 先用只读 SMB 拷贝，后续按需以原生 P/Invoke 或 [LTRData/DiscUtilsFs](https://github.com/LTRData/DiscUtilsFs/)（已支持 `net10.0`）实现。 |

---

## 3. 总体架构与模块切分

整个系统按**单向无环依赖（DAG）**切分为 7 个核心模块 + 2 个薄展示壳，禁止跨层回指或循环依赖：

```text
                    +-------------------------------------+
                    |      LastLogon (WPF) / LastLogon.Cli |  <-- 薄交互层（展示、参数、导出触发）
                    +------------------+------------------+
                                       |
          +----------------------------+----------------------------+
          |                            |                            |
          v                            v                            v
+-------------------+      +-----------------------+      +--------------------+
| Forensics.Acquire |      | Forensics.Correlation |      | Forensics.Integrity|
| (Windows 采集器)   |      | (会话重建 / 跨机关联)   |      | (清除/断层/回拨)    |
+---------+---------+      +-----------+-----------+      +---------+----------+
          |                            |                            |
          v                            +-------------+--------------+
+-------------------+                                |
|  Forensics.Bundle | <--+                           v
| (证据包/SHA-256)   |    |        +------------------+------------------+
+---------+---------+    |        |                                     |
          |              |        v                                     v
          |              | +------------------+               +--------------------+
          |              +-|  Forensics.Evtx  |               | Forensics.Registry |
          |              | | (离线 .evtx 解析) |               | (离线 ProfileList) |
          |              | +--------+---------+               +---------+----------+
          |              |          |                                   |
          +--------------+----------+-----------------------------------+
                                    |
                                    v
                     +------------------------------+
                     |    Forensics.Abstractions    |  <-- 纯不可变模型与接口（零外部依赖）
                     +------------------------------+
```

### 各模块职责、边界与独立性说明

#### 模块 1：`LastLogon.Forensics.Abstractions`（纯领域契约）
- **职责**：定义全局共享的不可变记录类型与接口，不包含任何 I/O、第三方库或 Windows 专属 API。
- **核心类型**：
  - `EvidenceArtifact`（`Host`、`Kind`、`RelativePath`、`SizeBytes`、`Sha256`、`AcquiredUtc`）
  - `ForensicTimelineEntry`（`TimeUtc`、`Host`、`Channel`、`EventId`、`EventRecordId`、`Category`、`AccountSid`、`AccountName`、`AccountDomain`、`SessionId`、`LogonId`、`LogonType`、`SourceIp`、`WorkstationName`、`ArtifactSha256`、`RawFields`）
  - `ProfileRegistryRecord`（`Host`、`Sid`、`ProfileImagePath`、`LoadTimeUtc`、`UnloadTimeUtc`、`IsDeleted`）
  - `IntegrityFinding`（`Severity`、`Host`、`Channel`、`Kind`、`TimeUtc`、`Details`、`RelatedRecordIds`）
  - `ReconstructedSession`（`Host`、`AccountSid`、`AccountName`、`SessionId`、`LogonId`、`StartUtc`、`EndUtc`、`SourceIp`、`Events`）
- **依赖**：仅 .NET 10 BCL。

#### 模块 2：`LastLogon.Forensics.Bundle`（证据包与哈希链）
- **职责**：负责创建、打开与校验本地 Case 目录（`manifest.json` + `raw/<host>/...`），提供只读流访问与导出器（CSV / JSONL / 完整性报告）。
- **核心接口**：
  - `IEvidenceBundleReader`：按主机和工件类型枚举只读 `Stream`，并可按需重算 SHA-256 核验证据未被篡改。
  - `IEvidenceBundleWriter`：接收采集流，写入磁盘的同时流式计算 SHA-256，最后原子落盘 `manifest.json`。已请求但未能采集的工件（被占用的日志、离线主机、被拒绝的名称）记入清单的 `notAcquired` 列表（空列表表示"全部采集"，旧版清单没有此列表，表示未知），使 `analyze`、`verify` 与界面在日后重新读取证据包时仍能指出缺口，而不是只有执行采集的人知道。清单中的文本在读取时经 `SafeText` 处理。
  - `TimelineExporter`：统一以 `InvariantCulture` 与 ISO-8601 UTC（`O` 格式）输出 CSV（保留公式注入转义）与 JSONL。
- **依赖**：仅 `Abstractions`。

#### 模块 3：`LastLogon.Forensics.Evtx`（离线事件日志解析与归一化）
- **职责**：封装 [EricZimmerman/evtx](https://github.com/EricZimmerman/evtx)，将各渠道原始 `.evtx` 解析并归一化为 `ForensicTimelineEntry` 流。该库对被截断、被擦除、被改动的块**不报任何错误，只是少读记录**（实测：截断 3 MB 的日志仍按"完整"读出较少记录且 `ErrorRecords` 为空；一个 VSS 副本里它漏读了 107 条）。因此 `EvtxFileChecks` **不依赖该库**，直接核对文件本身：文件头校验和、每个块的签名、块头校验和、记录区校验和、逐条遍历记录（签名、大小、`EventRecordID` 连续、与块头声明的范围一致），以及"库读出的记录数"与"块中实际的记录数"是否相等；差异作为 `ParseIncomplete` 完整性发现上报（仅在 `-p:UseEzEvtx=true` 构建中生效）。这些检查在真实日志上验证过：干净导出与仍在写入的活日志（脏标志已置位，最新记录在文件头尚未计数的块中）零误报；Windows 自己判为"已损坏"的 VSS 副本、被截断或擦除的日志均被发现。**无法发现**的是"所有数字都被改对"的整体重写，那需要依靠时间线中 `EventRecordID` 的断层分析。
- **该库的 XML 与 Windows 的不同**：`Event` 元素没有命名空间（归一化器因此拒绝了每一条记录，二进制 `.evtx` 路径从未真正产出过时间线）、时间没有时区、所有文本被转义两次。`EvtxLibraryXml` 修复这三点，并已在约 76,000 条真实记录上与 Windows 事件日志 API 逐字段比对（时间线用到的字段一致）。**无法修复**的保持原样：值中的换行被写成"逗号加空格"、列表值用逗号连接、十六进制为大写、时间与 GUID 的格式不同。修复只针对 evtx 1.5.2，包版本钉死，升级须重新比对（有测试守卫）。
- **文本可显示性**：证据中的文本由产生证据的一方决定，所有进入界面、终端与导出的文本（事件字段、`manifest.json` 中的名称、案件文件夹名）都经 `SafeText` 处理：控制字符、改变文字顺序的字符与"不显示任何形状"的字符（零宽空格、软连字符、韩文填充符、盲文空白符、携带不可见文字的 Unicode 标签字符等）显示为替换字符；波斯语与 emoji 所需的连接符、变体选择符、方向标记以及旗帜 emoji 末尾的标签字符保留。
- **覆盖的渠道与事件映射**：
  - `Security`：`4624`（登录成功，区分 Type 2/3/7/10）、`4625`（失败登录）、`4634`/`4647`（注销）、`4648`（显式凭据横向跳板）、`4672`（特权分配）、`4778`/`4779`（RDP 会话重连/断开）、`4800`/`4801`（锁屏/解锁）、`1102`（安全日志被清除）。
  - `System`：`7001`/`7002`（Winlogon 登录/注销）、`104`（系统日志被清除）、`6005`/`6006`/`6008`（开/关机与异常断电，用于解释无 7002 的未闭合会话）。
  - `Microsoft-Windows-User Profile Service/Operational`：`1`/`3`（配置加载/卸载）。
  - `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`：`21`（会话登录）、`22`（Shell 启动）、`23`（注销）、`24`（断开）、`25`（重连）（参考 [Cyber Triage](https://www.cybertriage.com/artifact/terminalservices_localsessionmanager_log/) 与 [Magnet Forensics](https://www.magnetforensics.com/blog/rdp-forensic-analysis-of-windows-remote-desktop-protocol-artifacts/)）。
  - `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational`：`1149`（**明确归类为 `RdpNetworkArrival`**，绝不标为认证成功，参考 [Ponder The Bits](https://ponderthebits.com/2018/02/windows-rdp-related-event-logs-identification-tracking-and-investigation/)）。
- **依赖**：`Abstractions` + NuGet `evtx`。

#### 模块 4：`LastLogon.Forensics.Registry`（离线注册表 `ProfileList` 解析）
- **职责**：封装 [EricZimmerman/Registry](https://github.com/EricZimmerman/Registry)，离线读取 `SOFTWARE` Hive（若同目录存在 `SOFTWARE.LOG1`/`.LOG2` 则自动重放事务日志），提取 `Microsoft\Windows NT\CurrentVersion\ProfileList\*` 下的权威 `SID`、`ProfileImagePath`、`LocalProfileLoadTimeHigh/Low`、`LocalProfileUnloadTimeHigh/Low` 及已删除子键。
- **依赖**：`Abstractions` + NuGet `Registry`。

#### 模块 5：`LastLogon.Forensics.Integrity`（反取证与篡改检测器）
- **职责**：纯函数分析引擎，输入同一主机/通道的 `ForensicTimelineEntry` 序列，输出 `IntegrityFinding` 列表：
  1. **显式清除告警**：命中 `Security 1102` 或 `System 104`，提取清除者 SID/账户与 `LogonId`。
  2. **RecordID 断层检测**（借鉴 [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw)）：按单通道按 `EventRecordID` 排序，识别非日志循环边界处的编号空洞（捕获外科手术式删单条记录）。
  3. **异常静默时间窗**：在高频日志（如 `Security`）中标记超过可配置阈值的空白窗口。
  4. **时钟回拨检测**：检测 `EventRecordID` 递增但 `TimeUtc` 显著倒退（例如超过 5 分钟）的记录对。
- **依赖**：仅 `Abstractions`。

#### 模块 6：`LastLogon.Forensics.Correlation`（会话重建与跨主机关联）
- **职责**：纯内存聚合引擎，不碰任何文件或网络：
  1. **身份补全**：用 `ProfileRegistryRecord` 的 `SID ↔ ProfileImagePath` 表和事件内的 `AccountName` 交叉补齐缺名记录（取代原 ACL 猜测）。
  2. **单机会话生命线重建**：按 `(Host, LogonId)` 与 `(Host, SessionId)` 将 `1149 → 4624 → 21 → 22 → 24/4800 → 23/4634` 串联为 `ReconstructedSession`，并结合 `6008`（异常断电）区分“仍在线”与“掉电未注销”。
  3. **跨主机横向移动透视**（借鉴 [LogonTracer](https://github.com/jpcertcc/logontracer)）：在多主机证据包内按 `AccountSid` 或 `SourceIp` 构建轻量化邻接索引，回答“某账号/某来源 IP 在窗口期内依次访问了哪些机器、先后顺序如何”，并聚类 `4625` 爆破波次。
- **依赖**：仅 `Abstractions`。

#### 模块 7：`LastLogon.Forensics.Acquisition`（Windows 只读采集器）
- **职责**：唯一包含网络与 Windows 远程访问逻辑的模块。
  - 复用现有 `TcpPortProbe`（1.5s 异步 445/135 预检防僵尸占槽）与 `ComputerTarget`（FQDN 限定防投毒）。
  - **Phase 2 实现**：通过只读 SMB 流式拷贝目标机 `\\<PC>\C$\Windows\System32\winevt\Logs\` 下目标 `.evtx` 文件至 `IEvidenceBundleWriter`（实时算 SHA-256）；对被系统占用的只读拷贝失败记录明确原因并支持降级采集。
  - **Phase 3 扩展接口**：预留 `IRawFileReader` 扩展点，后续可在本地应急响应模式下通过卷影副本（VSS）或只读原始卷读取锁定中的 `SOFTWARE` / `Security.evtx`，不污染核心采集编排逻辑。
- **依赖**：`Abstractions` + `Bundle`（以及现有 `ComputerTarget`/`TcpPortProbe`）。

#### 上层薄交互壳：`LastLogon.Cli` 与 `LastLogon` (WPF)
- **`LastLogon.Cli`**（新增，跨平台 `.NET 10`）：提供 3 个子命令：
  - `lastlogon-cli acquire --computers ... --out ./case-01`（Windows 采集并固化哈希）
  - `lastlogon-cli analyze ./case-01 --out ./report --format jsonl,csv`（全平台离线解析、完整性检测、会话重建）
  - `lastlogon-cli correlate ./case-01 --sid ... --ip ...`（跨主机横向透视）
- **`LastLogon` (WPF)**：作为桌面前端，新增“打开证据包 / 离线 `.evtx` 目录”与“采集证据包”入口，在界面顶部增加完整性告警条（Integrity Banner），复用的仍是上述同一套 `Core/Forensics` 引擎。

---

## 4. 模块独立测试策略

每个模块都可以在**无域、无远程主机、无 UI**的前提下独立执行自动化测试：

| 模块 | 测试方式与夹具 | 验证重点 |
|---|---|---|
| `Bundle` | 内存流 + 临时目录 | `manifest.json` 读写、篡改 1 字节后 SHA-256 校验必失败、CSV 公式注入与 `InvariantCulture` |
| `Evtx` | 仓库内嵌极小匿名 `.evtx` 测试样本（或合成 BinXml 流） | `4624`/`4648`/`1102`/`21-24`/`1149` 字段提取、`1149` 绝不标为认证成功、损坏块跳过不崩溃 |
| `Registry` | 最小离线测试 Hive + 模拟 `.LOG1` | `ProfileList` 的 `FILETIME` 高低位拼装、`SID ↔ Path` 映射、损坏单元格容错 |
| `Integrity` | 纯内存构造 `ForensicTimelineEntry[]` | `1102`/`104` 检出、`EventRecordID` 断层（如 100→105）、时间倒退 >5m、正常日志循环不误报 |
| `Correlation` | 纯内存构造多主机事件流 | 单机 `LogonId`/`SessionId` 会话串联、`6008` 异常断电闭合、跨主机 `SourceIp`/`SID` 横向链路 |
| `Acquisition` | Mock `IRemoteFileSource` + Mock `TcpPortProbe` | 445 不可达 1.5s 短路不占槽、部分文件锁定不丢弃已采集文件、取消令牌及时释放 |

---

## 5. 分阶段实施路线与验收标准

### Phase 1：离线取证引擎 MVP + 跨平台 CLI（优先落地，可在 macOS `.NET 10` 直接开发与验证）
- **交付模块**：`Abstractions`、`Bundle`、`Evtx`、`Integrity`、`LastLogon.Cli`（`analyze` 子命令）。
- **验收标准**：
  1. 指向任意本地 `.evtx` 目录，能在数秒内解析 `Security`/`System`/`UPS`/`LSM`/`RCM` 日志并输出统一 JSONL + CSV 时间线。
  2. 自动检出 `1102`/`104` 清除事件、`EventRecordID` 断层与时钟回拨并写入完整性报告。
  3. 本机 `dotnet build` 与各模块独立单元测试全部通过（0 Warning, 0 Error）。

### Phase 2：只读远程采集与证据包固化（Windows 域内验证）
- **交付模块**：`Acquisition` + `LastLogon.Cli`（`acquire` 子命令）。
- **验收标准**：
  1. 对 5 台真实域机执行采集，离线机在 1.5s 内短路释放并发槽，在线机拉回原始 `.evtx` 并生成可复验的 SHA-256 `manifest.json`。
  2. 全程不打开目标机 `NTUSER.DAT`。

### Phase 3：离线注册表 `ProfileList` + 会话重建与跨主机关联
- **交付模块**：`Registry`、`Correlation`、`LastLogon.Cli`（`correlate` 子命令）。
- **验收标准**：
  1. 能离线解析 `SOFTWARE` Hive（含 `.LOG1`/`.LOG2` 重放）补全 `SID ↔ ProfilePath` 与加载/卸载时间。
  2. 单机会话正确串联 RDP `1149 → 4624 → 21 → 22 → 24 → 23`，跨主机按账号/IP 输出横向跳转时间序。

### Phase 4：WPF 前端整合与旧路径退场
- **交付内容**：在 `ScanWindow` 接入“打开证据包 / 离线分析”和顶部完整性红旗告警条；根据 `scripts/domain-probe.ps1` 在真实域网的实测结论，决定退役或下沉旧的 SMB ACL 猜测与 `NTUSER.DAT` 锁探测代码。
