# verdict — 把 AI agent skill 的能力契约「钉住，并在时间维度上执行」

> 状态：SPEC（落地设计稿，定位已按竞品源码核查修正） · 工作名 `verdict`（可逆）
> 与 `vibeguard` 配对：vibeguard 防**你自己的 agent**在**你的代码**上犯错；verdict 钉住**第三方 skill** 的真实能力，并在它**装完变脸**或**运行时越界**时抓现行。
> 本地草稿 → 即将发布为公开仓库 `majiayu000/verdict`。

---

## 1. 一句话定位

**verdict 不是又一个扫描器**（declared-vs-actual 静态扫描 SkillSpector / Cisco 已做）。
verdict 做的事：**把一个 skill 的真实能力固化成契约，钉住它的内容哈希，然后在时间维度上执行**——

1. **装完变脸检测**：内容哈希钉住，发现 post-install drift / rug-pull；
2. **运行时越界裁判**：拿钉住的契约审 agent 轨迹的实际行为；
3. **安装→运行连续性**：同一份契约串起安装期与运行时——这是护城河。

**fail-closed**（catalog/allowlist 错误必须报错或 500，不 warning + fallback）。本地优先，Rust。

## 2. 竞品与差异化（一手源码核查，2026-07）

### 事实（高置信度，附源码证据）
- **NVIDIA SkillSpector 已做 declared-vs-actual**：LP1（代码用了未声明能力）/ LP4（声明了但无对应代码）/ TP4（描述-行为不符），declared 侧显式读 SKILL.md `allowed-tools`。actual 侧是**正则关键词**。rug-pull 是「版本 pin + manifest 措辞」单趟正则，唯一 hash 是 finding 误报抑制指纹——**不做 skill 文件内容哈希钉住**。
- **Cisco skill-scanner 已做 declared-vs-actual，两层**：静态层（allowed-tools vs 正则，确定性低精度）+ 行为层（description vs **AST dataflow**，语义级但**判定委托 LLM、要 API key、默认关闭**）。hash 用于 policy 指纹/finding 去重/VT 查询——**无内容基线漂移比对**。
- **Invariant mcp-scan**：tool pinning 在闭源服务端；客户端无本地 pinning；数据层虽扫 skill 文件，但**本地/离线 skill 内容哈希钉住是白地**。
- **SKILL.md 规范**：无 network/fs/subprocess/secret 的结构化声明字段，只有 `allowed-tools`（工具白名单）+ 自由文本 `compatibility`。

### 站得住的差异化（修正后）
| 维度 | 白地状态 |
|---|---|
| **skill 文件内容哈希钉住（drift/rug-pull，本地离线）** | ✅ 干净——三家开源代码均无 |
| **运行时轨迹裁判（拿契约审 agent 实际行为）** | ✅ 干净——三家全是纯静态，无运行时组件 |
| **安装→运行连续性（同一契约串两执行点）** | ✅ 干净——无人有 |
| declared-vs-actual 扫描 | ⚠️ 降级为「生成契约的手段」，收窄为**确定性、离线、无需 LLM/API key**（区别于 Cisco 行为层的 LLM 判定） |

### 动机事件（真实，多源核实）
CSO Online：恶意 skill 通过 Cisco/NVIDIA/skills.sh **全部静态扫描后切换 payload**，触达 26,000 用户。**内容哈希钉住就是它的解药**——扫描通过≠安装后不变，钉住内容才能抓变脸。

## 3. 核心数据模型（产品的心脏）

**Capability Contract（能力契约）**——一个 skill 一份，安装时与运行时共用：

```jsonc
{
  "skill_id": "...",
  "content_hash": "sha256:...",          // 内容哈希钉住：检测「装完变脸」（CSO 防御）
  "declared": { "allowed_tools": [], ... },   // 来自 SKILL.md frontmatter（确定性解析）
  "actual":   { "network": bool, "subprocess": bool, "secret_access": bool, ... }, // 源码分析（MVP 字符串信号；目标：确定性 taint/AST，无 LLM）
  "verdict": "match | overreach | suspicious",
  "findings": [ ... ]
}
```

**关键设计**：安装时生成的契约持久化为 `.verdict/contracts/<hash>.json`，**既是漂移比对的基线，也是运行时审计的参照**。一条数据模型串起 P1 和 P2——这是别人没有的结构。

## 4. 与 vibeguard / registry 的组合（复用，不重造）

| verdict 需要 | 复用什么 | 接入方式 |
|---|---|---|
| 运行时轨迹输入 | vibeguard `~/.vibeguard/events.jsonl`（实测 36MB/60,030 条；字段 `session`/`tool`/`decision`/`detail`/`hook`/`reason`/`project_hash`/`ts`） | 直接读 |
| Rust 分发 + 溯源 | `vibeguard-runtime` 预编译二进制 + SHA256 + gh attestation | 复制 `setup.sh` 模式用于 skill 内容钉住/溯源 |
| 检测 spec | vibeguard SEC-12/13/14/16/17 规则 | 当检测清单 |
| 分发渠道 | **registry（505★）+ spellbook（237★）** | skill 安全工具走 registry |

## 5. 范围：两期，MVP 必须小

### P1 — skill 契约生成 + 内容哈希钉住（先出）
```
verdict scan  <path|url|zip>   # 生成 Capability Contract（declared vs actual）
verdict pin   <skill>          # 记录 content_hash + 契约到 .verdict/contracts/（漂移基线）
verdict watch                  # 重扫 + 哈希比对，变了就 fail-closed 告警（CSO 解药）
verdict attest <skill>         # gh-attestation 式溯源签名
```
**MVP 最小切面**：scan（已实现骨架）+ pin + watch。actual 侧 MVP 用字符串信号，**精度调优（信号按来源加权：脚本 vs 散文）是 M1 核心**——实测已暴露文档 URL/散文词的误报。

### P2 — 运行时轨迹裁判（主战场，M0 已验证需求）
```
verdict audit <events.jsonl|session>
  # 1. boundary      越权——实际 file/net/tool 访问超出契约 declared
  # 2. fidelity      计划偏离
  # 3. knowing-doing 该用的工具没用（arXiv:2605.14038）
  # 4. long-horizon  长程保真度衰减（微软 DELEGATE-52）
```
**M0 已验证**：1,255 条真实轨迹筛出 55 条 overreach（含反复 ssh+docker 到远程、触碰 token/.env 文件），需求成立。

## 6. 里程碑
| | 交付 | 验证 |
|---|---|---|
| M0 ✅ | P2 最小裁判器跑自己 events.jsonl | 55/1255 overreach，需求成立 |
| M1 | P1 精度调优（信号按来源加权） | 消除文档 URL/散文词误报，保住真 curl\|sh 检出 |
| M2 | P1：pin + watch 内容哈希钉住 | 模拟「装完改 payload」fail-closed 告警 |
| M3 | P2 MVP：boundary 越权裁判 | 复现一条越权轨迹被裁决 |
| M4 | P2：fidelity + knowing-doing | ECE 校准评分（借 vibeguard `eval/`） |

## 7. 风险
1. **静态层会被绕过**（CSO 证明）→ 卖点锁定**内容哈希钉住 + 运行时裁判**，不是模式匹配。
2. **declared-vs-actual 已被 SkillSpector/Cisco 占**→ 对外**不能**笼统说「做 declared-vs-actual」，必须精确到「钉住 + 运行时执行 + 连续性」。
3. **actual 侧精度**（M0/真实扫描已暴露误报）→ 信号按来源加权 + 目标确定性 taint/AST。
4. **范围膨胀**（U-04/U-32）→ MVP 只做 scan+pin+watch，其余 DEFER。

## 8. 技术选型
- Rust（与 vibeguard-runtime/litellm-rs/argus 一致）。
- 预编译二进制 + SHA256 + gh attestation（复制 vibeguard `setup.sh`）。
- 输入纯本地；无网络依赖；无 LLM/API key（区别于 Cisco 行为层）。

## 9. 仓库布局
```
verdict/
├── SPEC.md  README.md  LICENSE  CONTRIBUTING.md  SECURITY.md  CODE_OF_CONDUCT.md
├── Cargo.toml
├── src/
│   ├── main.rs             # CLI: scan(可用) | pin/watch/attest/audit(fail-closed 占位)
│   ├── lib.rs  contract.rs
│   └── scan/{mod.rs, frontmatter.rs, actual.rs}
├── tests/scan.rs + fixtures/
├── spikes/m0_trajectory_judge.py
└── .github/{workflows/ci.yml, ISSUE_TEMPLATE/*, pull_request_template.md}
```
