# IPMorph

定时监听本机公网 IP 并在 IP 变化时自动触发插件联动的轻量平台：

- **底层监听器**：参考 [ddns-go](https://github.com/jeessy2/ddns-go) 的多接口轮询设计，按顺序请求多个公网 IP 探测接口，任一成功即采用；定时轮询、持久化状态、仅在 IP 变化时触发 `ip.changed` 事件。
- **插件化联动**：每个插件是独立的 Python 小插件包（`plugin.json` + `plugin.py`），在受限沙箱子进程中运行；安装后**立即自动触发一次**。
- **内置阿里云防火墙插件**：IP 变化时自动同步阿里云 ECS 安全组入方向规则 —— 按当前公网 IP/32 放行指定端口，并清理描述匹配的旧 IP 规则。仅依赖 Python 标准库，无需安装阿里云 SDK。
- **内置 10 款通知插件**：Server酱、Bark、钉钉、飞书、Telegram、PushPlus 推送加、Discord、微信（公众号模板消息）、企业微信群机器人、Webhook（HTTP POST/GET），IP 变化时自动推送通知。
- **内置 9 款 DDNS 插件**：华为云 DNS、腾讯云 DNSPod、阿里云 DNS、花生壳、DNSPod（Token API）、FreeDNS、ChangeIP、DynDNS、No-IP，IP 变化时自动新增或更新对应域名的 A 记录。
- **Web 管理 GUI**：登录鉴权、概览仪表盘、监听设置、插件管理（配置 / 启停 / 立即运行 / 运行记录 / 卸载）、插件市场与 ZIP 上传、运行日志。
- **零第三方依赖**：核心与内置插件仅使用 Python 标准库，可直接运行。

仓库地址：<https://github.com/samdan0809/IPMorph>

## 部署方式

| 方式 | 适用场景 | 说明 |
| --- | --- | --- |
| **Docker Compose + GHCR 镜像（推荐）** | 服务器、NAS、VPS、长期运行 | 拉取预构建的多架构镜像，数据持久化在命名卷 `ipmorph-data` |
| **Docker Run + GHCR 镜像** | 不想克隆仓库 | 一条命令直接拉取并运行 GHCR 镜像 |
| **Docker Compose 本地构建** | 二次开发或无法访问 GHCR | 克隆源码后使用仓库内 `Dockerfile` 本地构建 |
| **直接运行 Python** | 本机快速试用、二次开发 | 只需 Python 3.9+，无需 `pip install` |
| **Windows exe** | Windows 本机免 Python 运行 | 从 GitHub Actions 制品或 Releases 下载 `IPMorph.exe`，双击即可 |

## Windows exe

无需安装 Python 与任何依赖。下载 `IPMorph.exe` 后放到任意目录双击运行，首次启动会在**控制台窗口**打印管理地址与自动生成的管理员密码。

- 数据默认保存在 exe 同级的 `data/`（配置、插件、密钥、日志），升级时直接替换 exe 即可，数据不会丢失。
- 支持全部命令行参数与环境变量，例如 `IPMorph.exe --port 9000 --data-dir D:\ipmorph-data`。
- 内置插件市场、Web 静态资源均已打包进 exe；插件沙箱由同一个 exe 的内部执行器启动，功能与源码运行一致。
- 打包由 `.github/workflows/build-windows-exe.yml` 自动完成：推送 `main` 或手动触发会产出 Actions 制品；推送 `v*` 标签会同时把 exe 附加到 GitHub Release。

本地自行打包：

```bash
python -m pip install pyinstaller==6.*
python -m PyInstaller --noconfirm --clean ipmorph.spec
# 产物：dist/IPMorph.exe
```

## Docker 部署（推荐）

要求：已安装 Docker 与 Docker Compose v2（`docker compose version` 可正常输出）。

### 镜像说明（GHCR）

- 镜像地址：`ghcr.io/samdan0809/ipmorph:latest`（支持 `linux/amd64`、`linux/arm64` 多架构）
- 镜像基于 `python:3.12-slim-bookworm`，应用仅依赖 Python 标准库
- 若 `docker compose pull` 提示 `unauthorized` / `denied`，需要先登录 GHCR 或镜像包尚未设为公开（登录方式见下文说明）

### 方式一：Docker Compose + GHCR 镜像（推荐）

```bash
git clone https://github.com/samdan0809/IPMorph.git
cd IPMorph
cp .env.example .env              # 可选：编辑管理员密码、端口、绑定地址、镜像标签
docker compose pull               # 拉取 ghcr.io/samdan0809/ipmorph:latest
docker compose up -d
docker compose logs ipmorph       # 查看首次启动自动生成的管理员密码
```

`.env` 可配置项：

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `IPMORPH_ADMIN_PASSWORD` | 管理员密码；留空则首次启动自动生成并打印到日志 | 空 |
| `IPMORPH_BIND_IP` | 宿主机端口映射绑定的地址；改为 `0.0.0.0` 表示对外监听（建议配合 HTTPS 反向代理） | `127.0.0.1` |
| `IPMORPH_HOST_PORT` | 宿主机映射端口（启动横幅与日志会自动显示该端口） | `8585` |
| `IPMORPH_PORT` | 容器内监听端口；一般保持默认即可 | `8585` |
| `IPMORPH_IMAGE_TAG` | GHCR 镜像标签（如 `latest` 或固定版本 `1.0.0`） | `latest` |
| `TZ` | 容器时区 | `Asia/Shanghai` |

启动后浏览器打开 `http://127.0.0.1:8585`，使用日志中的管理员密码登录（若在 `.env` 中设置了 `IPMORPH_ADMIN_PASSWORD`，则使用该密码）。首次启动会在命名数据卷 `ipmorph-data`（挂载到容器 `/data`）中生成 `admin_password.txt` 以及配置、插件、日志数据，重启或重建容器后保持不变。

若 `docker compose pull` 提示 `unauthorized` / `denied`，可先登录 GHCR 后重试：`echo <TOKEN> | docker login ghcr.io -u samdan0809 --password-stdin`（Token 需 `read:packages`）。

### 方式二：Docker Run + GHCR 镜像（无需克隆仓库）

```bash
docker run -d --name ipmorph --restart unless-stopped \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8585:8585 \
  -v ipmorph-data:/data \
  -e TZ=Asia/Shanghai \
  -e IPMORPH_ADMIN_PASSWORD='你的强密码' \
  ghcr.io/samdan0809/ipmorph:latest
```

如修改了 `-p` 中冒号前的宿主机端口（例如 `-p 127.0.0.1:9000:8585`），可同时添加 `-e IPMORPH_PUBLIC_PORT=9000`，启动横幅与日志会显示该访问端口（Docker Compose 方式已自动传入）。

### 方式三：Docker Compose 本地构建（不使用预构建镜像）

```bash
git clone https://github.com/samdan0809/IPMorph.git
cd IPMorph
cp .env.example .env              # 可选
docker compose up -d --build      # 本地构建并启动（镜像名与 GHCR 相同，仅存在于本机）
docker compose logs ipmorph
```

容器内默认监听 `0.0.0.0:8585`（可通过 `IPMORPH_PORT` 修改），数据目录为 `/data`；容器以非 root 用户 `ipmorph`（uid/gid `1000`）运行，开启 `no-new-privileges`，并内置基于 `GET /healthz` 的 `HEALTHCHECK`。

### 常用运维命令

```bash
docker compose ps                  # 查看运行状态与健康状态
docker compose logs -f ipmorph     # 跟踪日志
docker compose restart             # 重启
# 更新到最新 GHCR 镜像（数据卷保留）
docker compose pull
docker compose up -d
# 本地构建方式更新
git pull
docker compose up -d --build
docker compose down                # 停止并移除容器（保留 ipmorph-data 数据卷）
docker compose down -v             # 停止并删除数据卷（会清空配置、插件、密钥与日志，慎用）
```

### 对外提供访问（HTTPS 反向代理）

默认只将容器端口映射到宿主机 `127.0.0.1:8585`，仅本机可访问。如需局域网或公网访问，推荐保持该绑定并在同机前置 Nginx / Caddy 等 HTTPS 反向代理（或使用内网穿透 / Cloudflare Tunnel 等）；如果反向代理运行在其他主机或容器中，可在 `.env` 中设置 `IPMORPH_BIND_IP=0.0.0.0`。

Nginx 示例：

```nginx
server {
    listen 443 ssl http2;
    server_name ipmorph.example.com;
    ssl_certificate     /etc/nginx/ssl/fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8585;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### 容器环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `IPMORPH_HOST` | 容器内监听地址 | `0.0.0.0`（Dockerfile 中设置） |
| `IPMORPH_PORT` | 容器内监听端口 | `8585` |
| `IPMORPH_PUBLIC_PORT` | 启动横幅与日志中显示的访问端口（仅影响显示，不改变监听端口）；使用 `-p` 映射到非 8585 宿主机端口时设置为宿主机端口 | 与 `IPMORPH_PORT` 相同 |
| `IPMORPH_DATA_DIR` | 容器内数据目录 | `/data` |
| `IPMORPH_ADMIN_PASSWORD` | 管理员密码（可选） | 空，自动生成 |
| `IPMORPH_MARKET_SYNC` | 插件市场自动同步（`1` 开启 / `0` 关闭） | `1` |
| `TZ` | 时区 | `Asia/Shanghai` |

### 备份与恢复数据卷

```bash
docker compose exec ipmorph tar czf - -C /data . > ipmorph-data-backup.tar.gz
# 恢复（先停止服务）
docker compose stop ipmorph
docker run --rm -i -v ipmorph-data:/data python:3.12-slim-bookworm tar xzf - -C /data < ipmorph-data-backup.tar.gz
docker compose start ipmorph
```

### Docker 部署注意事项

- 配置、插件（含密钥）和日志都在数据卷 `/data` 内，随容器重建保留；只有 `down -v` 或删除数据卷才会清空，请妥善备份。
- 若改用宿主机目录绑定挂载（如 `-v ./data:/data`），请确保该目录属主为 uid `1000`（例如 `sudo chown -R 1000:1000 ./data`），否则非 root 容器用户无写权限。
- 容器内插件沙箱仍以 `ipmorph` 用户运行；请只安装可信插件，并通过默认的 `127.0.0.1` 绑定 + HTTPS 反向代理对外提供服务。
- 各平台 AccessKey / Token / DDNS 密钥等敏感配置请通过 Web 界面填写（保存于数据卷内权限 0600 的配置文件），不要写入镜像或提交到仓库。

## 直接运行（Python）

要求：Python 3.9+（在 macOS + Python 3.14 上验证，无需 `pip install`）。

```bash
git clone https://github.com/samdan0809/IPMorph.git
cd IPMorph
python3 main.py
```

首次启动会在终端打印管理界面地址与自动生成的管理员密码，例如：

```
  IPMorph v1.0.1  ·  公网 IP 定时监听 + 插件化联动
  ==========================================================
  Web 管理界面 : http://127.0.0.1:8585
  管理员密码   : xxxxxxxxxxxx  （首次启动自动生成）
  密码文件     : .../data/admin_password.txt
  数据目录     : .../data
  IP 监听      : 运行中，每 60 秒检测一次（10 个探测接口）
```

打开 `http://127.0.0.1:8585` 登录即可。密码保存在 `data/admin_password.txt`（权限 0600），修改该文件后重启生效。

### 启动参数与环境变量

```bash
python3 main.py --host 127.0.0.1 --port 8585 --data-dir ./data
python3 main.py --password '你的临时密码'      # 仅本次启动生效，也可用环境变量 IPMORPH_ADMIN_PASSWORD
```

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `--host` | Web 监听地址 | `127.0.0.1`（仅本机访问；监听非本机地址会记录安全警告） |
| `--port` | Web 监听端口 | `8585` |
| `--data-dir` | 运行数据目录（配置、插件、日志） | 项目下 `data/` |
| `--password` | 本次启动的管理员密码 | 读取 `data/admin_password.txt`，不存在则自动生成 |

以上 `--host` / `--port` / `--data-dir` 也可通过环境变量 `IPMORPH_HOST` / `IPMORPH_PORT` / `IPMORPH_DATA_DIR` 提供默认值（命令行参数优先）。

> 如果需要对公网暴露 Web 界面，请在前面加 Nginx/Caddy 等 HTTPS 反向代理，并保持强密码。

## 使用流程：安装阿里云防火墙插件

1. 登录 Web 界面，确认「概览」已检测到当前公网 IP。
2. 进入「插件市场」→「阿里云安全组防火墙」→ 点击「安装插件」，在弹窗中填写配置并确认：
   - **AccessKey ID / AccessKey Secret**：建议使用仅授予 ECS 安全组管理权限的 RAM 子账号 AccessKey（如自定义策略只允许 `ecs:DescribeSecurityGroupAttribute`、`ecs:AuthorizeSecurityGroup`、`ecs:RevokeSecurityGroup`），不要使用主账号密钥。
   - **地域 RegionId**：如 `cn-shenzhen`。
   - **安全组 ID**：如 `sg-wz9iwus1kfbj6ku36gm9`。
   - **放行端口**：英文逗号分隔，如 `83,3306,3389,2866,2867,26378,36379`（仅支持单个端口，最多 100 个）。
   - **规则描述**：用于识别由本插件管理的规则，只会清理/管理入方向且描述完全一致的规则。
   - **协议**：`tcp` / `udp`。
3. 点击「安装并自动运行」→ 插件安装完成后立即自动触发一次运行，并弹出运行结果：
   - 先调用 `DescribeSecurityGroupAttribute` 获取当前安全组入方向规则；
   - 为当前公网 IP 新增缺失的放行规则（**先新增，成功后再清理旧规则**；新增失败时不会删除旧规则，避免失联）；
   - 清理描述匹配但 IP/端口/协议已过期的旧规则；
   - 幂等：规则已是最新状态时不产生任何变更。
4. 之后每隔检测间隔轮询公网 IP；IP 变化时触发 `ip.changed`，自动重复上述同步。未变化时仅触发 `ip.checked`（本插件不订阅，不会重复调用阿里云 API）。
5. 在「插件管理」中可随时「配置」「立即运行」「运行记录」「卸载」，或通过开关启停插件。

## 内置通知插件

插件市场内置以下 10 款通知插件，均订阅 `ip.changed` 事件（检测到公网 IP 变化时触发；手动「立即运行」也会发送一次；IP 未变化时不会重复推送）。在「插件市场」点击「安装插件」填写配置并确认，安装后会自动触发一次运行并弹出结果。

| 插件 ID | 名称 | 说明与主要配置 |
| --- | --- | --- |
| `serverchan` | Server酱 | `SendKey`（SCT 开头走 Server酱 Turbo，sctp 开头自动使用 Server酱³ 地址） |
| `bark` | Bark 推送（iOS） | `Device Key`，可选 `Bark 服务器地址`（默认 `https://api.day.app`，支持自建服务）、分组、提示音 |
| `dingtalk` | 钉钉群机器人 | 机器人 `Webhook`、可选加签密钥 `SEC...`、消息类型（markdown / text）、可选 @ 手机号 |
| `feishu` | 飞书群机器人 | 机器人 `Webhook`（支持飞书与 Lark 域名）、可选签名校验密钥、消息类型（interactive 卡片 / text） |
| `telegram` | Telegram Bot | `Bot Token`、`Chat ID / @频道用户名`、消息格式（HTML / 纯文本）、可选话题 ID、静默发送 |
| `pushplus` | PushPlus 推送加 | `Token`、消息模板（markdown / txt / html）、可选群组编码 `topic` |
| `discord` | Discord Webhook | 频道 `Webhook URL`、可选 Embed 卡片 / 纯文本、自定义机器人名称 |
| `wechat` | 微信（公众号模板消息） | `AppID`、`AppSecret`、接收者 `OpenID`、模板 `ID`、模板字段映射（JSON）、可选点击跳转链接；`access_token` 自动缓存并在失效时重试 |
| `wecom` | 企业微信群机器人 | 群机器人 `Webhook`、消息类型（markdown / text） |
| `webhook` | Webhook（HTTP POST/GET） | 目标 `URL`、请求方法 `POST/GET`、请求体类型（JSON / 表单 / 纯文本）、请求体/查询参数模板、自定义请求头 |

通用配置与占位符：

- 多数插件支持可选「通知标题」，留空时自动生成 `公网 IP 变化：旧 IP → 新 IP`。
- 通知正文默认包含旧 IP、当前 IP、时间、探测接口与触发方式。
- Webhook 支持占位符：`{event}`、`{trigger}`、`{changed}`、`{ip}`、`{old_ip}`、`{provider}`、`{time}`、`{title}`、`{content}`。POST 留空请求体模板时自动生成默认 JSON / 表单 / 文本；JSON 模板中占位符请放在引号内（`{changed}` 为 `true`/`false`，不加引号）；GET 留空查询模板时自动携带默认参数。
- 微信模板消息的字段名必须与所选模板一致，默认映射为 `first`、`keyword1`、`keyword2`、`remark`，可在「模板字段映射（JSON）」中修改（值可写为 `{"value": "...", "color": "#173177"}`）。

> 安全限制：所有插件网络请求均在沙箱内发出，仅允许 `http/https` 的 80/443 端口，禁止访问内网/回环/保留地址（如 `192.168.x.x`、`10.x.x.x`、`127.0.0.1`、`localhost`），且 URL 必须使用域名而非直接填写 IP。因此 Webhook 与 Bark 自建服务器不支持内网地址；其余插件仅允许访问对应服务商域名。Telegram 需要服务器能直连 `api.telegram.org`。

## 内置 DDNS 插件

插件市场内置以下 9 款 DDNS（动态域名解析）插件，均订阅 `ip.changed` 事件：检测到公网 IP 变化时自动把指定主机记录的 A 记录同步为当前公网 IP；安装后立即自动运行一次并弹出结果，也可在「插件管理」中手动「立即运行」。所有插件仅依赖 Python 标准库，运行前会校验当前 IP 必须为公网 IPv4（拒绝内网、回环、链路本地与保留地址）。

| 插件 ID | 平台 | 更新方式与主要配置 |
| --- | --- | --- |
| `huawei-dns` | 华为云 DNS | AK/SK 签名（SDK-HMAC-SHA256），`AccessKey`、`SecretKey`、区域（默认 `cn-north-4`）、主域名、主机记录、TTL；自动查询公网 Zone 与 A 记录集，不存在时创建、存在则更新、已一致时跳过 |
| `tencentcloud-dnspod` | 腾讯云 DNSPod | 腾讯云 API 3.0（TC3-HMAC-SHA256 签名），`SecretId`、`SecretKey`、主域名、主机记录、解析线路、TTL；调用 `DescribeRecordList / CreateRecord / ModifyRecord` |
| `aliyun-dns` | 阿里云云解析 DNS | RPC 签名（HMAC-SHA1），`AccessKey ID`、`AccessKey Secret`、主域名、主机记录、TTL、解析线路；调用 `DescribeDomainRecords / AddDomainRecord / UpdateDomainRecord` |
| `oray-huashengke` | 花生壳（贝锐 Oray） | `https://ddns.oray.com/ph/update`，Basic 认证（花生壳账号/密码）、`User-Agent: Oray`，配置花生壳域名；解析 `good` / `nochg` 及错误码 |
| `dnspod` | DNSPod（经典 Token API） | `https://dnsapi.cn/` 表单接口，`Token ID`、`Token`、主域名、主机记录、解析线路、TTL、可选联系邮箱；调用 `Record.List / Record.Create / Record.Modify` |
| `freedns` | FreeDNS（afraid.org） | 「FreeDNS 更新地址（含 Token）」（整段粘贴控制台复制的 Direct URL 或 v2 随机 Token 地址，自动脱敏保存）、`IP 传参方式`（`auto` / `myip` / `address` / `none`）；支持 v2 `sync.afraid.org/u/<token>/` 与 v1 `update.php?<token>` |
| `changeip` | ChangeIP | `https://nic.changeip.com/nic/update`，Basic 认证（用户名/密码）+ 主机名 + `myip`；兼容 `200 Successful Update` 与 `good` / `nochg` 风格返回 |
| `dyndns` | DynDNS（Dyn） | `https://members.dyndns.org/nic/update`（可切换 `/v3/update`），用户名 + 密码/Updater Client Key、主机名、可选联系邮箱；解析 `good/nochg/badauth/nohost/notfqdn/abuse/badagent/dnserr/911` 等返回码 |
| `noip` | No-IP | `https://dynupdate.no-ip.com/nic/update`，用户名/邮箱或 DDNS Key、主机名、可选联系邮箱（用于组装 No-IP 要求的 User-Agent）；解析 `good/nochg/nohost/badauth/badagent/!donator/abuse/911` |

通用行为与配置建议：

- **幂等同步**：仅在 `ip.changed` 事件触发；记录已指向当前公网 IP 时直接返回「无需更新」，不调用写入接口。云 DNS 类插件（华为云、腾讯云、阿里云、DNSPod）在记录不存在时自动创建 A 记录，存在但 IP 不同则更新。
- **权限最小化**：阿里云建议使用仅授予云解析 DNS 权限的 RAM 子账号（如 `AliyunDNSFullAccess` 或仅允许 `alidns:DescribeDomainRecords`、`alidns:AddDomainRecord`、`alidns:UpdateDomainRecord`）；腾讯云建议使用仅授予 DNSPod 权限的 CAM 子账号（如 `QcloudDNSPodFullAccess`）；华为云建议使用仅授予 DNS 权限的 IAM 用户。所有密码、Token、AccessKey/Secret 均通过 Web 界面填写，保存在权限 0600 的配置文件中，接口返回与运行日志自动脱敏。
- **域名填写**：云 DNS 类的「主域名」填写 `example.com`（不带 `www`），「主机记录」填写 `www` 或 `@`（`@` 表示根域名）；花生壳 / ChangeIP / DynDNS / No-IP 填写完整主机名（如 `test.oray.com`、`home.dyndns.org`）。
- **网络限制**：沙箱仅允许访问各平台对应域名（`myhuaweicloud.com`、`tencentcloudapi.com`、`aliyuncs.com`、`oray.com`、`dnsapi.cn`、`afraid.org`、`changeip.com`、`dyndns.org`、`no-ip.com` / `noip.com`），且强制直连不走系统代理；如果服务器必须通过代理才能出网，则无法使用这些 DDNS 插件。
- **华为云区域**：接口域名为 `dns.<region>.myhuaweicloud.com`，请选择域名所在区域（如 `cn-north-4`、`cn-east-3`、`cn-south-1`）。
- **DNSPod 与腾讯云 DNSPod 的区别**：`dnspod` 使用 DNSPod 控制台的 API Token（`dnsapi.cn` 经典接口）；`tencentcloud-dnspod` 使用腾讯云 CAM 的 `SecretId/SecretKey`（`dnspod.tencentcloudapi.com` API 3.0），请按域名实际托管平台选择其一。

## 插件市场自动同步

插件市场会在启动时以及之后每 6 小时自动从官方 GitHub 仓库 `samdan0809/IPMorph` 的 `plugin_store/` 同步：

- 本地内置插件（镜像或项目目录中已有的插件）不会被覆盖；GitHub 上新出现而本地没有的插件会自动下载到数据目录的 `market/` 缓存（Docker 中为 `/data/market/`），与内置插件合并展示，无需重新部署镜像即可看到并安装新插件。
- 下载的插件同样经过 Manifest 白名单校验与 AST 静态安全审计，校验不通过的插件会被跳过并记录警告。
- 插件市场页面会显示最近同步时间，也可点击「刷新市场」立即手动同步。
- 网络不可用时不影响启动和已有功能，仅记录警告并按间隔重试；需要完全关闭自动同步时可设置环境变量 `IPMORPH_MARKET_SYNC=0`。

## 上传自定义插件

「插件市场」底部支持上传 `.zip` 插件包（最大 3MB，解压后最大 2MB，仅允许 `.py` / `.json` / `.md` / `.txt`）。插件包根目录需包含：

- `plugin.json`：插件清单
- `plugin.py`（或 manifest `entry` 指定文件）：入口，必须定义 `run(ctx)` 函数

上传安装成功后同样会**立即自动触发一次运行**。由于上传时无法预先填写配置，若插件有必填配置，首次自动运行会失败并给出清晰提示；随后在「插件管理 → 配置」中完善配置，再点击「保存并运行」即可。

最小示例：

```json
{
  "id": "hello-notify",
  "name": "IP 变化通知",
  "version": "1.0.0",
  "description": "IP 变化时记录一条日志",
  "entry": "plugin.py",
  "api_version": 1,
  "events": ["ip.changed"],
  "timeout_seconds": 15,
  "permissions": { "network": [], "storage": true },
  "config_schema": [
    { "key": "prefix", "label": "消息前缀", "type": "string", "required": false, "default": "新 IP" }
  ]
}
```

```python
def run(ctx):
    prefix = str(ctx["config"].get("prefix") or "新 IP")
    ctx["log"](prefix + ": " + str(ctx["old_ip"]) + " -> " + str(ctx["ip"]))
    count = int(ctx["state"].get("count", 0)) + 1
    return {
        "ok": True,
        "message": "已记录第 " + str(count) + " 次变化",
        "state": {"count": count},
        "data": {"ip": ctx["ip"]},
    }
```

打包：`cd 你的插件目录 && zip -r ../hello-notify.zip .`

### 插件接口

`run(ctx)` 接收一个字典并返回结果字典：

`ctx` 字段：

| 字段 | 说明 |
| --- | --- |
| `event` | `ip.changed`（IP 变化）或 `ip.checked`（检测完成但未变化） |
| `trigger` | `monitor`（定时监听）/ `install`（安装后自动触发）/ `manual`（手动运行或手动立即检测） |
| `changed` | 本次触发时 IP 是否变化（布尔值） |
| `ip` | 当前公网 IPv4 |
| `old_ip` | 上一次公网 IPv4（首次检测为 `None`） |
| `provider` | 提供当前 IP 的探测接口 ID |
| `timestamp` | ISO 8601 时间 |
| `config` | 该插件的配置（按 `config_schema` 保存，secret 字段在此为明文，注意不要写入日志） |
| `state` | 上次运行由插件保存的状态（`state.json`，最大 64KB） |
| `log(message)` | 记录插件日志（自动隐藏配置中的 secret 值） |

返回值：

| 字段 | 说明 |
| --- | --- |
| `ok` | 是否成功（默认 `True`） |
| `message` | 展示在运行结果与日志中的摘要 |
| `error` | 失败时的错误信息（可选） |
| `data` | 附加数据（dict，展示在运行结果中） |
| `state` | 需要持久化的状态（dict；需声明 `storage: true`；返回的 state 会写入 `data/plugin_data/<id>/state.json`） |

Manifest 字段：

| 字段 | 说明 |
| --- | --- |
| `id` | 小写字母/数字/`-`/`_`，2~48 位，全局唯一 |
| `name` / `version` | 展示名称与版本 |
| `entry` | 入口 `.py` 文件相对路径（禁止 `..`） |
| `api_version` | 目前仅支持 `1` |
| `events` | 订阅的事件：`ip.changed` 和/或 `ip.checked`（安装/手动触发不受此过滤） |
| `timeout_seconds` | 1~120 秒，超时强制终止子进程 |
| `permissions.network` | 允许访问的域名后缀白名单（如 `["aliyuncs.com"]`，匹配子域名；仅允许 80/443 端口）；为空则完全无网络权限 |
| `permissions.storage` | 是否允许写插件独立数据目录（`data/plugin_data/<id>/`） |
| `config_schema` | 配置表单定义，支持 `string` / `secret` / `number` / `select` / `bool`，支持 `required`、`default`、`placeholder`、`help`、`options`、`min`、`max` |

## 安全设计

- **安装期校验**：插件 Manifest 严格白名单校验；ZIP 安全解压（防 Zip Slip / 符号链接 / Zip Bomb）；AST 静态安全审计，拒绝危险模块导入、危险内置函数调用与私有/反射属性访问。
- **运行期沙箱**：每个插件在独立子进程（`python -I -S` + PEP 578 audit hook + 受限 builtins）中运行；文件读写仅限插件目录与自身数据目录，网络仅允许 `permissions.network` 声明的域名后缀与 80/443 端口，禁止子进程、ctypes、内网/回环地址与 Unix Socket；超时由父进程强制终止。
- **密钥与 Web 安全**：`secret` 配置在接口返回、日志与运行记录中自动脱敏，配置文件权限 0600；管理端提供密码登录、会话 Cookie、CSRF Token、登录限速与严格 CSP 等安全头。
- **安全边界**：沙箱用于降低不可信插件风险，并非虚拟机级隔离；请只安装可信来源插件，并使用低权限系统用户运行本服务，保护好运行数据目录。

## 测试

```bash
python3 -m unittest discover -s tests -v
```

测试覆盖静态审计与配置校验、audit hook 沙箱与端到端逃逸拦截、监听器、阿里云防火墙插件、10 款通知插件、9 款 DDNS 插件（含签名算法校验）、插件市场自动同步、Web API 安全与交互流程，共 130 项。

## 常见问题

- **为什么首次安装阿里云插件时提示鉴权失败？** 说明已成功连上阿里云 API（沙箱网络与签名工作正常），请检查 AccessKey 是否正确、是否启用、是否具备 ECS 安全组权限，以及 RegionId 是否匹配。
- **为什么通知插件提示「网络权限不足」或「禁止访问内网或保留地址」？** 插件沙箱仅允许 `http/https` 的 80/443 端口访问公网地址，禁止内网、回环、链路本地与保留地址，也禁止直接填写 IP 地址；请为 Webhook / Bark 使用公网域名，且不要填写非 80/443 端口。
- **为什么 Telegram 推送提示无法连接？** 插件在沙箱内直连 `api.telegram.org`（不走系统代理），国内网络环境通常无法访问，需要部署在可直连 Telegram 的网络环境中。
- **微信模板消息推送失败如何排查？** `errcode=40037` 检查模板 ID；`40003` 检查接收者 OpenID；`43004` 表示接收者尚未关注公众号。同时确认「模板字段映射（JSON）」中的字段名与公众号模板一致。
- **DDNS 插件提示鉴权失败怎么办？** 说明已连上对应平台接口（沙箱网络与签名工作正常），请按平台排查：阿里云检查 AccessKey 是否启用及是否有云解析 DNS 权限；腾讯云检查 CAM 子账号 SecretId/SecretKey 与 DNSPod 权限；华为云检查 AK/SK 与「区域」是否和域名所在区域一致（接口域名为 `dns.<region>.myhuaweicloud.com`）；DNSPod 检查 Token ID/Token 是否配套且域名归属该账号；花生壳 / ChangeIP / DynDNS / No-IP 检查用户名与密码（推荐使用 Updater Client Key / DDNS Key）。
- **云 DNS 插件提示找不到域名或 Zone？** 请确认域名托管在对应云厂商的公网 DNS（华为云需已创建公网 Zone 且域名状态正常），「主域名」填写 `example.com`（不带 `www`），「主机记录」填写 `www` 或 `@`；记录不存在时插件会自动创建 A 记录，无需手动预建。
- **为什么 No-IP / DynDNS 建议填写联系邮箱？** No-IP 要求更新请求的 `User-Agent` 包含可识别的程序名与维护者联系方式，不符合规范可能被限流或封禁；Dyn 也建议附带联系邮箱。留空时会使用 `IPMorph IPMorph/1.0.0 https://github.com/samdan0809/IPMorph` / `IPMorph-DynDNS/1.0.0` 默认标识。
- **FreeDNS 更新地址怎么填？** 登录 FreeDNS →「Dynamic DNS」页面：v1 复制 `Direct URL`（形如 `https://freedns.afraid.org/dynamic/update.php?<token>`）；推荐启用 Version 2 后复制随机 Token 地址（形如 `https://sync.afraid.org/u/<token>/`）。整段粘贴到「FreeDNS 更新地址（含 Token）」。`ip_param=auto` 时 v2 自动追加 `?myip=<IP>`、v1 自动追加 `&address=<IP>`；暂不支持 IPv6 地址（`v6.sync.afraid.org`）。
- **DDNS 插件会把内网 IP 写入解析吗？** 不会。所有 DDNS 插件在更新前都会校验当前 IP 必须为公网 IPv4，内网、回环、链路本地与保留地址会被拒绝并返回失败结果。
- **为什么刚安装通知插件就收到运行失败？** 安装后会自动触发一次运行；若未填写必填配置会失败并提示缺少项。可在「插件管理 → 配置」中补全后点击「保存并运行」，或重新安装并直接填好配置。
- **如何修改管理员密码？** 停止服务后编辑 `data/admin_password.txt` 为新密码（至少保证一定强度），重新启动即可；或在启动时使用 `--password` / 环境变量 `IPMORPH_ADMIN_PASSWORD`。
- **如何让服务常驻后台？** 可使用 `launchd`（macOS）、`systemd`（Linux）或 `nohup python3 main.py >/dev/null 2>&1 &` 等方式托管进程；数据目录请使用绝对路径。
- **为什么 IP 一直是同一台机器出口 IP？** 监听器检测的是运行本服务机器的出口公网 IP；如果部署在路由器或运营商 NAT 后的内网机器上，检测到的仍是该网络的出口公网 IP。
- **IPv6 支持？** 当前监听器面向 IPv4，IPv6 可作为后续扩展在 `ipmorph/ip_providers.py` 增加探测与解析。
