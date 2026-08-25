# FWX

基于 **nftables** 的 Linux 防火墙端口放行 / 封禁管理工具。轻量、安全、非侵入式。

**FWX 是建立在现有 nftables 环境之上的「增量端口管理器」，不是服务器防火墙接管工具。**

- 只使用 nftables 后端，**不提供 iptables 后端**，也没有任何 iptables 回退。
- 只管理 FWX 自己创建的规则，**不会主动清空、覆盖或重建服务器已有防火墙规则**。

## 是什么

FWX 在服务器已有的 nftables 规则之上，提供一层独立的、易识别的端口放行 / 封禁管理。

核心特性：

- 独立规则空间 `table inet fwx`，所有 FWX 规则都带 `fwx:` 注释标记；
- 安装/停用/卸载 FWX 都不会改变服务器原有规则（`ip filter`、`ip nat`、sing-box、Docker 等）；
- 查看端口时**同时显示**安装前已有规则（标记「系统原有」）和 FWX 规则（标记「FWX」）；
- SSH 防误封：封禁当前 SSH 监听端口时必须显式确认，防止把自己锁在外面；
- 支持 TCP / UDP / TCP+UDP、单端口、批量端口、端口范围；
- 规则持久化到 `/etc/fwx/rules.json`，重启后由 systemd 单元恢复。

## 支持系统

- Debian / Ubuntu、RHEL 系、Alpine
- init：systemd / OpenRC
- 架构：amd64、arm64、armv7、armv6、386、riscv64、s390x（Go 单二进制，CGO_ENABLED=0）

## 安装

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/k6nfmm7dbr-commits/fwx/main/fwx.sh)
```

安装器会：

1. 检测系统（Debian/Ubuntu、RHEL 系、Alpine）与 init（systemd/OpenRC）；
2. 检查 `nft`，缺失则按发行版自动安装 nftables，并确认 `nft --version` 可用；
3. 按 `uname -m` 从 `dist` 分支下载对应架构的 `fwx` 二进制，用 `SHA256SUMS` 校验；
4. 安装后执行 `fwx init`：保存安装前规则快照到 `/etc/fwx/baseline.{nft,json}`，并建立 FWX 自己的规则空间；
5. 注册 `fwx.service`（开机时只恢复 FWX 自己的规则）。

安装完成后运行 `fwx` 打开菜单。

## 卸载

```bash
fwx --uninstall
# 或
bash <(curl -fsSL https://raw.githubusercontent.com/k6nfmm7dbr-commits/fwx/main/fwx.sh) --uninstall
```

卸载只删除 FWX 二进制、配置、service，以及 FWX 自己创建的 `table inet fwx`。服务器原有 nftables 规则不受影响。

## 菜单

```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 FWX 防火墙管理
━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 1. 放行端口
 2. 封禁端口
 3. 查看放行、封禁端口
 5. 批量放行
 6. 批量封禁
 7. 防火墙设置
 0. 退出
━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

防火墙设置里只有「防火墙状态」（启用/停用 FWX 规则）和「返回」。

## CLI 使用方式

```bash
fwx allow 443            # 放行 443（默认 TCP + UDP）
fwx allow 443 tcp        # 放行 TCP 443
fwx allow 443 udp        # 放行 UDP 443
fwx allow 443 both       # 放行 TCP + UDP 443

fwx deny 3306            # 封禁 3306（默认 TCP + UDP）
fwx deny 3306 tcp
fwx deny 3306 udp
fwx deny 3306 both

fwx allow 80,443,10000-10100 tcp   # 批量放行
fwx deny  10000-20000 udp          # 批量封禁

fwx list                  # 查看放行、封禁端口
fwx status                # 同 list
fwx enable                # 启用 FWX 规则
fwx disable               # 停用 FWX 规则（不影响服务器原有规则）
fwx init                  # 初始化
fwx uninstall             # 卸载
fwx version               # 版本
```

## TCP + UDP 行为

`TCP + UDP` 是一级协议选项。选择它时内部生成两条 nftables 规则（tcp 一条 + udp 一条），但界面上合并显示为 `TCP + UDP`。CLI 里 `fwx allow 443` 默认就是 `TCP + UDP`。

去重逻辑：再次放行已存在的端口会提示「已存在放行规则，无需重复添加」；`TCP + UDP` 会分别检查 TCP 和 UDP，只补齐缺失的那一侧。

## 批量端口格式

支持三种形式混用（逗号分隔）：

```
80,443,8080
10000-10100
80,443,8080,10000-10100
```

校验规则：

- 端口范围 1–65535；
- 起始端口不得大于结束端口；
- 重复项自动去重；
- 非法输入直接拒绝，不执行任何 shell 命令（无注入风险）。

## FWX 安全设计

### 不会修改服务器原有规则

- FWX 的所有规则都在独立的 `table inet fwx` 里；
- 绝不执行 `nft flush ruleset`，也绝不删除 `inet`/`ip`/`ip6`/`bridge`/`arp`/`netdev` 里任何已有 table；
- 不修改、不删除、不重建用户已有 table/chain/rule/policy；
- 不覆盖 `/etc/nftables.conf`，不重启/停止 nftables 服务；
- 停用 FWX 只是移除 `table inet fwx`，**不会** `systemctl stop nftables`；
- 每次 FWX 规则更新采用「先 `nft -c` 校验，再原子应用」的方式，且只作用于 FWX 自己的 table。

### 仅使用 nftables

FWX 只依赖 `nft` 命令。系统缺失时提示「当前系统未安装 nftables」，安装器会按发行版安装，安装后再次确认 `nft --version` 可用；无法使用则安装失败并明确报错，**不会回退到 iptables**。

### SSH 防误封

封禁当前 SSH 监听端口（通过 `sshd -T` 和 `ss -lntp` 综合检测，不写死 22）时，必须显式输入 `YES` 才继续（CLI 非交互模式下需追加 `--force`）。默认取消操作。

### 规则持久化

FWX 状态保存在 `/etc/fwx/`：

```text
/etc/fwx/config.json      FWX 是否启用 / 版本 / 初始化时间
/etc/fwx/rules.json       FWX 自己创建的放行/封禁规则
/etc/fwx/baseline.nft     FWX 安装前的 nftables 快照（只读参考，绝不回放）
/etc/fwx/baseline.json    同上的 JSON 结构化形式
```

重启服务器后，`fwx.service` 读取 `rules.json` 只恢复 FWX 自己的规则；若 FWX 状态为 `disabled` 则不恢复。

## 查看端口

「查看放行、封禁端口」读取真实 nftables ruleset（优选 `nft -j list ruleset`），汇总可可靠识别的端口规则，并明确标记来源：

```text
协议         端口          来源
TCP          22            系统原有
TCP          80            系统原有
TCP + UDP    8443          FWX
```

对于无法可靠简化的复杂规则（sets、maps、verdict maps、jump、interface 条件、IP 条件、ct state 等），不会猜测，而是归入「复杂规则 / 无法简化」区域，宁可告知无法简化，也不误报某端口已放行。

## 常见问题

**Q: FWX 会清空我的防火墙吗？**
不会。FWX 只操作 `table inet fwx`，不会 flush ruleset，也不会动你的任何已有规则。

**Q: 支持 iptables 吗？**
不支持。FWX 只有 nftables 后端，系统没有 nft 时提示你安装，不会退回 iptables。

**Q: 停用 FWX 会影响系统原有规则吗？**
不会。停用只是把 FWX 自己的 table 移除，服务器原有规则保持原样。

**Q: 卸载 FWX 会删我的规则吗？**
不会。卸载只删 FWX 二进制、配置、service 和 `table inet fwx`。

**Q: 为什么有的端口显示在「复杂规则」里？**
因为该规则带有额外条件（如特定来源 IP、接口、ct state 等），FWX 无法确定它是否代表「全局端口放行/封禁」，所以宁可标记为复杂，也不误报。

## 开发

```text
cmd/fwx/                     入口（CLI + 菜单）
internal/nft/                nft 命令封装 / JSON 解析 / 规则简化 / 快照
internal/firewall/           放行 / 封禁 / 冲突处理 / 状态 / 初始化 / 卸载
internal/safety/             端口校验 / SSH 防锁检测
internal/config/             /etc/fwx 状态文件读写
internal/ui/                 终端菜单渲染
```

质量门禁：`gofmt` / `go vet ./...` / `go test ./...`（含 race）。

```bash
go test ./...
go vet ./...
gofmt -l .
```
