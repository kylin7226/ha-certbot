# AGENTS.md

给接手维护本仓库的 AI 工具和贡献者看的说明。面向用户的文档是 `README.md`，本文件只写代码里不容易直接看出来的背景和约束。

## 项目定位

- 本项目是 **Home Assistant 自定义集成（HACS）**，不是 Supervisor add-on。集成自己用 certbot 官方的 `acme` 库走 ACME dns-01 签发证书并自动续期，不依赖 add-on，也不需要 `openssl` 命令行。
- 用户的目标环境包含 HA Container（没有 Supervisor），所以不能假设有 `/ssl` 共享目录或可以手工进容器装包。
- 之所以用 certbot 的 `acme` 库：容器里没有 `openssl` 命令行，而 `acme.sh` 签发证书时硬依赖它，无法降级运行。同理，实现一个新功能前先找现成的、有人在维护的开源库来复用，只自己写没人覆盖的最后一段。候选库要写明版本号，并先对照 HA 的依赖约束确认能装得上再推荐。
- 仓库是 `kylin7226/ha-certbot`。HA 内部 domain 是 `ha_certbot`，目录是 `custom_components/ha_certbot/`。`acme` 是协议名和上游依赖库名，不是需要清理的旧品牌。
- 旧项目 `hassio-addon-acme` 和它留下的旧集成 domain `acme_cert` 是被替换的对象。本项目只保留从 `acme_cert` 条目导入配置的迁移路径，不要去改旧仓库。
- 支持多家 DNS 服务商是明确需求（Cloudflare、阿里云等），不能只支持一家。

## 目录

```
custom_components/ha_certbot/
  __init__.py       条目加载/卸载/版本迁移，注册服务 ha_certbot.issue_certificate
  config_flow.py   配置流程 v2（菜单、新建、导入旧条目、凭证校验）、重新配置、重新认证、选项流程
  coordinator.py   状态刷新、定时检查、后台签发任务、卸载时收尾
  acme.py          ACME 客户端、私钥、证书检查、原子发布、证书状态
  dns.py           dns-lexicon 封装、服务商特例、超时、TXT 生效检查
  migration.py     从旧 acme_cert 条目复制账户和证书
  sensor.py        证书状态传感器
  const.py         常量：配置键、默认值、内置 CA、状态、事件名
  errors.py        日志脱敏
  brand/           集成图标：icon.png 为 256×256，icon@2x.png 为 512×512，透明背景，四周不留空白
tests/
  conftest.py       测试夹具；把组件包挂成 cert_test_component，并禁止真实网络
  test_*.py         离线单元测试
  ha_smoke.py       用真实 HA 包跑配置流程、条目加载和服务（需要先安装 homeassistant）
```

## 关键约束

改代码前先读这一节，下面几条都踩过坑。

### 依赖版本不能随手升级

`manifest.json` 的 `requirements` 钉死了 `acme==5.7.0` 和 `dns-lexicon==3.26.0`。Home Assistant 自带的 Cloud 组件（hass-nabucasa）在 HA 2026.11.x 和 2026.12.0 里都精确要求 `acme==5.7.0`，集成如果要求别的 `acme` 版本，HA 安装依赖时会直接冲突。上游已经有更新的 `acme`，不能用。

`requirements-test.txt` 里的 `cryptography`、`pyOpenSSL`、`requests`、`probatio` 版本要和 HA 对应版本的官方约束文件保持一致，核对方法是把下面 URL 里的版本号换成目标 HA 版本后读取：

```
https://raw.githubusercontent.com/home-assistant/core/<版本>/homeassistant/package_constraints.txt
```

升级 HA 最低版本或新增 HA 版本时，按这个方法重新核对，不要凭记忆。Home Assistant 每出一个新的正式版本，都要重新做一次这项核对。

### 配置向导第一次打开时会先安装依赖

用户第一次打开配置向导时，HA 会先在处理这个请求的过程中安装 `manifest.json` 的 `requirements`，装完才返回第一步。安装期间浏览器一直显示“正在启动 ha-certbot 的配置向导，请稍候”，这一步发生在导入 `config_flow.py` 之前，集成代码无法显示进度或超时。

- HA 执行的是 `python -m uv pip install <包> --index-strategy unsafe-first-match --upgrade --constraint package_constraints.txt`，沿用 HA 进程自己的环境变量，所以给容器设置 `UV_DEFAULT_INDEX` 可以让它改用镜像。失败后每个包自动重试 3 次。
- 实测（2026-12-08，本机）：网络不通但连接不立即断开时，一次尝试约 250 秒才失败，一个包合计十几分钟；连接被直接拒绝时约 6 秒一次。
- 用户反馈“向导一直停在请稍候”时，先让用户在容器里查进程和日志，不要先改 `config_flow.py`。2026.11.1 和 2026.12.0 的这段逻辑相同。
- 下载过程不写日志：默认日志级别下，源码里的 `Attempting install of` 这条 INFO 记录不会出现在 `home-assistant.log` 里，安装成功也没有提示。判断是否还在下载，用 `ps aux | grep -v grep | grep 'uv pip'`；判断是否失败，用 `grep 'Unable to install package' /config/home-assistant.log`。2026-12-08 在官方容器镜像里实测。
- 本机可以用 podman 跑官方镜像 `ghcr.io/home-assistant/home-assistant:<版本>` 来复现，挂载一个配置目录并放入集成，监听本机端口即可。
- 容器实测结果（2026-12-08，官方镜像 2026.11.1 和 2026.12.0，接口调用，不是浏览器操作）：
  - 使用默认源时，向导第一步迟迟不出现，日志里是 `dns-lexicon` 安装失败（约 245 秒后报错，随后自动重试）。
  - 给容器设置 `UV_DEFAULT_INDEX` 指向清华镜像后，向导第一步约 7 秒返回。
  - 阿里云凭据校验通过；Staging 和正式环境的 Let's Encrypt 证书都签发成功，证书文件、私钥权限和域名都与预期一致，签发后服务商侧没有遗留校验记录。
  - 重新配置（换凭据）、选项流程、自动续期和卸载没有在容器里走过。

### HA 接口

- HA 2026.11 起用 `probatio` 兼容层替代 `voluptuous`，代码里的 `vol` 来自 `probatio`，不要改成直接依赖 `voluptuous`。
- `iot_class` 在 manifest 里是必填项，除非 domain 在 hassfest 的例外列表里。
- 传感器按 `has_entity_name` 命名，实体名是 `<条目标题> Certificate`。条目标题里的撇号会被 HA 转成下划线，例如 `Let's` 变成 `let_s`，写文档示例时要按这个规则。
- 选项流程的 `config_entry` 在 HA 2026.11 起是只读属性，由框架在初始化完成后填充。选项流程类不要定义构造函数，也不要给 `self.config_entry` 赋值，否则用户在设置页点“配置”会得到 500 错误。本仓库的写法是 `async_get_options_flow` 直接返回无参实例，在 `async_step_init` 里读 `self.config_entry`。
- 平台的加载和卸载必须走配置条目管理器：`hass.config_entries.async_forward_entry_setups` 和 `hass.config_entries.async_unload_platforms`。`hass` 对象本身没有这两个方法。
- 条目级的后台任务用 `entry.async_create_background_task` 创建，随条目卸载自动取消；卸载时的收尾用 `entry.async_on_unload` 注册。

### 文案和文档要一起改

用户可见的文本分散在几个地方，改动时必须同步：

| 改动 | 要同步的文件 |
|------|--------------|
| 配置流程的步骤、错误、中止原因 | `strings.json`、`translations/en.json`、`translations/zh-Hans.json` |
| 选项流程的字段 | 同上 |
| 传感器的状态名 | 同上 |
| 服务及其参数 | `services.yaml` 和 `strings.json` |
| 选项默认值、取值范围、属性、事件数据 | `README.md` |

`en.json` 必须和 `strings.json` 内容相同，中英文的键集合必须一致，`tests/test_config_flow.py` 里有测试守着这条。

### 不泄露凭据

DNS 凭据和 EAB 凭据不能出现在日志、错误信息、服务异常里。新的错误路径要经过 `errors.py` 的 `redact`，并在测试里断言凭据不会出现。

### 发布相关的值被测试锁定

`tests/test_acme.py` 的 `test_release_materials_and_ci_are_consistent` 检查 `manifest.json` 的版本、`hacs.json` 的最低 HA 版本、CI 矩阵的第一项和 `LICENSE`。改这些值时要一起更新该测试。

## 本地验证

需要 Python 3.14。在独立虚拟环境里执行，不要装到系统 Python：

```bash
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-test.txt
python -m pytest tests -q -p no:cacheprovider
```

`pytest` 跑的是离线测试，`conftest.py` 会禁止一切网络连接。它不需要安装 Home Assistant：`test_config_flow.py` 用桩模块替代 HA，所以它不能证明真实 HA 接口兼容。

要验证真实 HA 接口，另装一个 HA 版本再跑冒烟脚本：

```bash
python -m pip install "homeassistant==2026.12.0" -r requirements-test.txt
python -m pip check
python tests/ha_smoke.py
```

冒烟脚本用真实的 HA 类跑配置流程、条目加载、重新配置和卸载，但凭证校验和平台转发是打桩的。

要在真实前端里看配置向导，用本机安装 Home Assistant（`homeassistant==<版本>`）跑一个独立配置目录，再用系统 Chrome 加 `playwright-core` 以无界面方式打开“添加集成”对话框。Qoder 内置浏览器的页面连不上本机 HA 的 WebSocket，不能用来做这项验证。登录时需要同时写入 `hassTokens` 里的 `access_token` 和 `refresh_token`，只写访问令牌前端会报“无法连接”。

## CI 和发布

`.github/workflows/checks.yaml` 有三个作业：

- `regression`：不装 HA 的离线回归。
- `homeassistant`：矩阵，每一项安装一个 HA 版本后跑 `ha_smoke.py`。目前是 2026.11.1（最低版本）和 2026.12.0。
- `release`：只在 `main` 上、前两个作业全部通过后运行，把当前提交推到 `release/<北京时间日期>-<运行编号>` 分支。分支已存在时跳过，所以重跑同一编号是幂等的。

release 分支按日期命名是为了保留历史：出问题时可以回到任何一次通过检查的提交。这些分支是累积的，不要清理，也不要把命名改回按版本号的形式。远端还留着一条按旧方式命名的 `release/v2.0.0-3`，删不删由仓库所有者决定。

推送之后要跟进到底：确认最新一次运行的提交号就是刚推的那个、结果是否通过、release 分支是否生成。只报告“已推送”不算完成。

给矩阵加新的 HA 版本时，放在最低版本之后，并更新 `README.md` 的“开发验证”一节。

仓库已有 git tag `v2.0.0`（指向 `88ba875`），GitHub Release 还没有创建，HACS 靠 Release 判断更新，这是一个已知的待办。创建 tag 或 Release 是对外操作，做之前要向仓库所有者确认版本号。

### 本机网络会拦截 DNS 查询

签发前 `wait_for_txt` 会直接向权威服务器的 53 端口查询，确认记录已生效。本机所在网络会接管所有发往 53 端口的查询（UDP 和 TCP 都一样），由网络中的设备代替权威服务器应答，并且可能返回过期很久的缓存。

- 判断方法：`dig @1.2.3.4 example.com` 有应答，就说明存在拦截；`1.2.3.4` 本身不提供解析服务。
- 2026-12-08 实测：服务商接口里创建的记录几秒内就能被 Google 和阿里的 HTTPS 公共解析查到，但本机“直连权威服务器”看到的是早已删除的旧值，签发因此报 `TXT record ... was not published within 180 seconds`。
- 在本机排查签发失败时，先用上面的命令确认是不是这个原因。它是测试环境的问题，不要据此修改 `dns.py` 的等待逻辑。
- 这种失败发生在向 CA 提交验证之前，不会消耗 CA 的失败次数限制。等本机查不到旧值后再触发一次签发即可，实测可以成功，但等待生效会明显变慢。

## 还没有验收的部分

以下几项没有在真实环境里跑过。改动相关代码后不要声称这些已经验证：

- 真实 HA 浏览器里的配置页面表现。例外：新建证书的第一步表单和旧条目菜单这两步，已在本地无界面 Chrome 加 HA 2026.12.0 里显示正常；其余步骤、选项流程和重新认证对话框没有在浏览器里走过。
- 配置流程里凭据校验之后的各步骤在浏览器里的表现，以及重新配置、选项流程、自动续期和卸载在真实容器里的表现。
- 阿里云以外的 DNS 服务商。
- HA 2026.11.1 的冒烟只在 CI 里跑，本地环境不一定覆盖。

已经实测过的：阿里云的凭据校验、校验记录的创建与删除，以及 Let's Encrypt Staging 和正式环境的在线签发（官方容器镜像 2026.12.0，通过接口完成配置流程）。

用户要求环境信息以实测为准：不确定容器或 HA 版本里的情况时，给出只读的诊断命令让用户去查，不要猜。

## 协作约定

这一节是仓库所有者在以往协作中明确提出的工作方式。

### 做事的顺序

- 较大的改动先给出设计或步骤清单，经确认后再写代码。中途按用户给出的编号清单逐项核对，标了“先不要做”的项不要顺手做掉。
- 改完之后做一轮全面自检再汇报，不要只报单点结果。
- 不要在旁支问题上反复纠结。同一个障碍第二次还过不去，就停下来说明受阻点并给出可选方案，让用户决定。每项结论用足够的最省成本的方式验证一次即可，不叠加多余的验证。
- 本地因网络或缺少工具而卡住时，可以把验证挪到 GitHub Actions 里跑，那里的网络不受限制。但涉及目标环境兼容性的失败，必须在本地用同版本的环境复现，不能拿 CI 反复试错。

### 环境事实

- 用户的环境以实测为准。需要环境事实时，先给出可以直接粘贴执行的只读探测命令，并说明各种输出分别对应哪条路线，等用户回贴结果后再定方案。如果用户已经在容器里，就直接给容器内可用的命令。不要凭镜像内容或文档去猜。
- 不要把密钥或令牌的内容写进命令行、对话或文件。校验密钥材料时用直接读文件的命令。

### 仓库和 CI

- 用户的界面语言和沟通语言是中文；`README.md` 是中文，界面文案有中英两份。
- 仓库是公开的，不要往仓库文件里写本机的个人信息、访问方式或凭据。
- 用户自己的仓库，提交和推送一起做。强推、删除远端分支、改写历史属于破坏性操作，要先确认。
- 用户说 CI 失败时，先查清最新几次运行各自对应的提交和状态，确认当前失败的到底是哪一次再排查。界面上可能同时留着旧的失败记录，修复后的那次还在跑。
- CI 的运行状态是公开信息，不登录也能读到。读不到详细日志时，先说明缺的是什么，再请用户处理；不要提取浏览器里的凭据，也不要让用户把凭据贴进对话。
- `main` 上的推送只有改动了工作流 `paths` 列表里的文件（组件代码、测试、`requirements-test.txt`、`hacs.json`、`LICENSE`、工作流本身）才会触发 CI 并生成 release 分支。只改 `README.md` 或本文件的推送不会运行，也就没有对应的 release 分支。推送前把本地测试跑完。
- 文档里的数字和名称（服务商数量、实体 ID、依赖版本）要以实际查询结果为准，不要估算。
