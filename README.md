[English](./README.en.md) | **简体中文** · [Website](https://skvet.lei6393.com) · [GitHub](https://github.com/SuperMarioYL/skvet)

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/hero-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/hero-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/hero-dark.svg">
  <img src="./assets/presentation/hero-light.svg" width="960" alt="Hero diagram">
</picture>

<h1 align="center">skvet</h1>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Noto+Sans+SC&weight=600&size=22&pause=1200&color=9E653B&center=true&vCenter=true&width=780&height=64&lines=%E8%A3%85%E5%89%8D%E4%B8%80%E6%AD%A5%EF%BC%8C%E5%85%88%E7%9C%8B%20Skill%20%E4%BC%9A%E5%AF%B9%E4%BD%A0%E6%9C%BA%E5%99%A8%E5%81%9A%E4%BB%80%E4%B9%88;%E9%9D%99%E6%80%81%E6%89%AB%E6%8F%8F%20shell%20%C2%B7%20hook%20%C2%B7%20%E5%A4%96%E8%81%94;%E9%A3%8E%E9%99%A9%E5%88%86%E4%B8%8E%20star%20%E6%95%B0%E6%97%A0%E5%85%B3" alt="skvet：装前一步，先看 Skill 会对你机器做什么">
</p>

**让 Skill 运行前，先检查它的行为**

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-9e653b?style=flat-square" alt="许可证 Apache-2.0"></a>
  <a href="https://github.com/SuperMarioYL/skvet/releases"><img src="https://img.shields.io/github/v/release/SuperMarioYL/skvet?color=9e653b&style=flat-square" alt="最新发布"></a>
  <a href="https://github.com/SuperMarioYL/skvet/actions/workflows/ci.yml"><img src="https://github.com/SuperMarioYL/skvet/actions/workflows/ci.yml/badge.svg" alt="CI 状态"></a>
  <img src="https://img.shields.io/badge/go-1.24-9e653b?style=flat-square&logo=go&logoColor=white" alt="Go 1.24">
  <img src="https://img.shields.io/badge/scans-Skill%20bundles-9e653b?style=flat-square" alt="扫描 Skill 包">
  <img src="https://img.shields.io/badge/stars%20%E2%89%A0%20safe-9e653b?style=flat-square" alt="star 数不等于安全">
</p>

skvet 扫描 Agent Skill 目录中的可执行脚本、生命周期钩子和外连模式，给出对应源码证据，并按可配置阈值返回风险结果。

## <img src="https://api.iconify.design/tabler/alert-triangle.svg?color=%239e653b&height=20" height="20" alt=""> 为什么需要它

Skill 不只包含 Markdown 指令，安装脚本和钩子也可能运行命令。安装前可先查看报告，定位每项发现对应的文件、行号和规则。

- **查看具体证据** — 每项发现包含规则、严重程度、行为类型和源码位置。
- **无需执行被扫描内容** — 规则检查读入内存的文件，本地扫描不会运行包内钩子。
- **设置 CI 阈值** — 通过 --fail-on 选择哪些风险等级返回退出码 2。

## <img src="https://api.iconify.design/tabler/topology-star-3.svg?color=%239e653b&height=20" height="20" alt=""> 架构

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/architecture-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/architecture-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/architecture-dark.svg">
  <img src="./assets/presentation/architecture-light.svg" width="960" alt="Architecture diagram">
</picture>

fetch 层接受本地目录或浅克隆 GitHub 仓库。发现阶段识别 SKILL.md 及支持的插件、钩子布局。shell、hook、network 规则生成发现项，评分模块排序并确定总体等级，文本和 JSON 输出共享同一结果。

| 组件 | 职责 |
| --- | --- |
| `Target` | local path or GitHub ref |
| `Discovery` | skill and hook layouts |
| `Rules` | shell / hooks / network |
| `Score + report` | findings and exit threshold |

## <img src="https://api.iconify.design/tabler/rocket.svg?color=%239e653b&height=20" height="20" alt=""> 安装与快速上手

需要 Go 1.24+；双样本演示使用 Python 3。

```bash
git clone https://github.com/SuperMarioYL/skvet.git
cd skvet
go build -o bin/skvet .
```

示例扫描仓库内的正常和恶意行为样本，报告实际风险等级和退出码。包含可疑行为的样本脚本只被读取，不会被执行。

```bash
python3 examples/presentation_demo.py
```

## <img src="https://api.iconify.design/tabler/terminal-2.svg?color=%239e653b&height=20" height="20" alt=""> 实际运行示例

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/process-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/process-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/process-dark.svg">
  <img src="./assets/presentation/process-light.svg" width="960" alt="Process diagram">
</picture>

Bundled fixtures demonstrate both passing and blocking CI outcomes without running their scripts.

```text
benign-skill: overall=LOW exit=0
  score=0 rules=
malicious-skill: overall=HIGH exit=2
  score=100 rules=SK-HOOK-001,SK-NET-001,SK-SHELL-001,SK-SHELL-002
Scope: static fixture analysis; no hooks, scripts or network calls executed.
```

完整命令与输出保存在 [docs/demo-results.json](./docs/demo-results.json). 输入和复现代码均随仓提供。

![已有终端录制](./assets/demo.gif)

保留已有录制供参考；上方文字示例给出当前可复现的操作。

## <img src="https://api.iconify.design/tabler/book.svg?color=%239e653b&height=20" height="20" alt=""> 用法

scan 接受一个目标。本地路径可离线使用；github.com/owner/repo 目标需要 Git 和网络。--json 保留详细证据，--fail-on none 输出报告而不因风险等级返回失败。上方最后一条命令会按预期返回 2。

```bash
./bin/skvet scan ./testdata/fixtures/benign-skill
./bin/skvet scan ./testdata/fixtures/malicious-skill --json --fail-on none
./bin/skvet scan ./testdata/fixtures/malicious-skill --fail-on medium
```

## <img src="https://api.iconify.design/tabler/adjustments.svg?color=%239e653b&height=20" height="20" alt=""> 配置

--fail-on 可选 none、low、medium、high，默认 high。分数上限为 100，单项 high 严重度发现也会直接产生 HIGH。未发现任何 Skill 的空目标报告 NONE。规则检查 shell、支持的钩子清单和外连模式；应关注源码证据，不应把分数当作概率。

## <img src="https://api.iconify.design/tabler/plug-connected.svg?color=%239e653b&height=20" height="20" alt=""> 集成与职责分工

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="./assets/presentation/integrations-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="./assets/presentation/integrations-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="./assets/presentation/integrations-dark.svg">
  <img src="./assets/presentation/integrations-light.svg" width="960" alt="Integrations diagram">
</picture>

skvet 分析 Skill 包自身。依赖漏洞检测、运行时沙箱和签名校验分别处理安装风险的其他部分。可以将发现项用于人工审查，通过 --json 向其他工具传递完整结果。

| 路径 | 已实现职责 |
| --- | --- |
| Local directory | scan an existing checkout |
| GitHub reference | temporary shallow clone |
| Text report | file and line evidence |
| JSON report | automation and CI gates |

## <img src="https://api.iconify.design/tabler/road.svg?color=%239e653b&height=20" height="20" alt=""> 限制与后续方向

- 静态模式匹配可能漏检，也可能标记合法命令。LOW 不代表安全保证。
- 远程扫描会下载仓库，但不会安装其中的 Skill。
- 记录结果仅覆盖随仓样本，不代表任意运行时行为或完整安全审计。
- 管道执行检测覆盖常见解释器写法（裸名、绝对路径、`sudo`/`exec`/`env` 前缀），但不覆盖带自身参数的包装形式（`env -i bash`、`sudo -u user bash`），这些按 MEDIUM 结算。
- 发现阶段会跟随本地符号链接的目录；远程扫描会跳过解析到克隆目录之外的符号链接。存在但无法读取的可扫描文件会给出 `SK-ACCESS-001` HIGH，不会按纯 prompt 的 LOW 处理；未读到任何可读文件的目标报告 `n/a`（没有可评估内容）。可扫描文件会完整读取，不在 1 MiB 处截断。

已实现本地和远程目标、源码证据、文本与 JSON 报告以及可配置退出阈值。后续方向包括文件系统和凭据读取模式、更多清单布局及专用 GitHub Action。尚未实现托管面板或自动隔离。

## <img src="https://api.iconify.design/tabler/license.svg?color=%239e653b&height=20" height="20" alt=""> 许可与贡献

许可见 [LICENSE](./LICENSE). 反馈问题时请提供最小输入、执行命令和实际输出。
