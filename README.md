<img width="1898" height="767" alt="image" src="https://github.com/user-attachments/assets/e74ce31a-75a6-492a-982b-a779b13fd4ca" /># Intrusion Detection Plus

`os-ids-custom-rules` 为 OPNsense 原生 IDS 增加单条 Suricata 规则编辑和 `.rules` 文件导入功能。

安装后菜单为：

```text
服务 / Services
└─ 入侵检测 / Intrusion Detection
   ├─ 管理 / Administration                 原生页面
   ├─ 策略 / Policy                         原生页面
   ├─ 自定义规则 / Custom Rules             本插件
   └─ 日志文件 / Log File                   原生页面
```

插件通过自己的 Menu.xml 合并同一个 `Services/IDS` 菜单节点，不覆盖 IDS 的控制器、页面或菜单文件。
原生管理页的顶部标签栏不是插件注册入口，因此此版本增加同级子页面。
菜单为 Custom Rules，页面提供中文的「手动规则」和「规则文件」两个标签页。

## 版本与兼容性

0.2.2 安装包适用于 OPNsense 26.7、FreeBSD 15 amd64。实测环境使用 Suricata 8.0.6 和 PHP 8.5.8。

规则表单已在 1440 × 900 和 430 × 780 视口验证。设备上已验证 Web API 保存和读回、规则文件导入及 Suricata 校验。仓库包含用于测试上传的告警示例。

安装包及 SHA-256 校验值见 [v0.2.2 Release](https://github.com/wangwanghaowh/Intrusion-Detection-Plus/releases/tag/v0.2.2)。

## 功能

- 手动规则列表支持搜索、添加、编辑、启停和删除。表单配置协议、动作、方向、源和目标地址及端口、描述、SID、rev 和匹配条件。
- 匹配条件可插入 `flow`、`http.uri`、`content`、`pcre` 等常用关键字，也可以直接编辑选项文本。
- 在「规则文件」中粘贴完整规则、导入 UTF-8 `.rules` 文件或导出编辑器内容。
- 文件上限 256 KiB；按 OPNsense 的规则导入管线要求，一条规则写在一个物理行中。
- 上传文件可整体启停，文件内可通过 `#` 注释管理单条规则。手动规则可直接在列表中逐条启停。
- 手动规则与文件分别保存到 `OPNsense/IDSCustomRules` 配置节点。0.1.0 保存的文件内容和启用状态可直接继续使用。
- 校验规则 SID、必需的 `msg`、手动规则与文件之间的重复 SID，以及与已有源规则的 SID 冲突。
- 使用目标设备真实 Suricata 执行 `-T --init-errors-fatal`。
- 应用时先校验，再原子写入插件专有规则源，调用原生 `installRules.py`，校验生成后的真实配置，再请求重载。
- 失败时尝试恢复旧规则源并重新部署；返回失败原因和回滚结果。
- 同一插件的部署操作互斥；保存和应用使用版本摘要，拒绝过期编辑覆盖。
- 使用原生登录会话、CSRF、ACL 和只读用户检查。

## 安装与使用

下载 Release 中的安装包，将其复制到防火墙的 `/tmp`。运行 `sha256 -q` 核对安装包摘要后，使用有权限的账户安装：

```sh
pkg add /tmp/os-ids-custom-rules-0.2.2.pkg
```

安装会注册模型和菜单、重启 configd、刷新插件配置。
从 0.1.0 升级且 Suricata 正在运行时，可按以下已验证的步骤安装并刷新插件后端：

```sh
env PKG_UPGRADE=true pkg add -f -I /tmp/os-ids-custom-rules-0.2.2.pkg
/usr/local/etc/rc.d/configd restart
configctl template reload OPNsense/IDSCustomRules
pkg query '%n %v' os-ids-custom-rules
```
安装后刷新浏览器，进入 `Services → Intrusion Detection → Custom Rules`。
非管理员需要分配 `Services: Intrusion Detection: Custom Rules` 权限。

1. 单条配置时，在「手动规则」点击「添加规则」，填写表单，然后点击「保存规则」。
<img width="1898" height="767" alt="image" src="https://github.com/user-attachments/assets/eb76519e-89b5-48b6-a689-cfe4baf6f9b6" />
2. 批量导入时，切换到「规则文件」，导入自己的 `.rules` 文件或 [HTTP 告警示例](examples/http-upload-demo.rules)，按需勾选「启用此规则文件」并保存。
<img width="1919" height="914" alt="image" src="https://github.com/user-attachments/assets/21c7352a-ece7-494a-b45c-9c2053d7ac94" />
3. 点击「校验已保存规则」，确认成功后点击「应用」。校验可检查已保存但暂未启用的文件，应用只部署启用的规则。
4. 在原生 Rules 页面按 SID 查找，结合服务日志和测试流量确认生效。阻断需要选择 IPS 捕获模式并启用 `drop` 规则。

**Save 保存的是期望配置。** 它不会立即部署，但开机恢复时会重新校验并尝试应用已保存的配置。
应用失败后保存内容仍然保留，旧规则源会尝试恢复；返回的错误包含回滚是否成功。
停用文件后也必须 Save、Apply，才能从运行规则中撤下这些签名。

## 数据和部署流程

```text
Web 编辑器
  → PHP API / 独立配置模型
  → config.xml 中的插件节点
  → 原生模板渲染 /var/etc/ids-custom-rules.json (0600)
  → configd 后端脚本
  → /usr/local/etc/suricata/rules/ids-custom-rules.rules
  → 原生 installRules.py
  → /usr/local/etc/suricata/opnsense.rules/ + installed_rules.yaml
  → 生成配置校验
  → Suricata USR2 重载请求（服务运行时）
```

导入文件会替换文件编辑器的内容，手动列表独立保存。应用时，两类启用规则合并为一个由插件维护的源文件。
规则内容不拼接到 shell 命令；后端使用固定参数和 subprocess 参数列表。
已经存在的同名外部文件或符号链接会被拒绝覆盖。
开机钩子只恢复规则，不启动 Suricata、不启用 IPS；错误写入系统日志。

## 卸载

```sh
pkg delete os-ids-custom-rules
```

真正卸载时会先尝试清空并撤下插件规则，再清理源文件；失败会阻止卸载，避免遗留仍工作的签名。
包升级通过 `PKG_UPGRADE` 跳过该撤下步骤。独立配置节点按 OPNsense 惯例保留，便于重新安装。
要同时清除配置，应另行通过配置管理处理，插件不自动修改其他配置节点。

## 构建与验证

本地测试：

```powershell
python -m unittest discover -s tests -v
```

复制源码到 OPNsense/FreeBSD 后，可在项目根目录构建而不安装：

```sh
python3 tools/build_package.py
```

或将 `plugins/security/ids-custom-rules` 放入完整的 OPNsense plugins 仓库对应的
`security/ids-custom-rules` 下，通过官方 `Mk/plugins.mk` 构建。
包内文件均安装在 `/usr/local` 下，构建脚本为 Python 脚本和开机钩子设置执行权限。

## 限制与验收重点

- 此包匹配本次检查的 FreeBSD 15 / amd64 环境；其他 OPNsense 版本需重新检查接口并构建验证。
- `reload_requested: true` 表示已发送重载请求，不表示已经确认引擎切换到新规则。应查看 Suricata 日志。
- 插件不重写原生策略；原生 Policies 和逐 SID 的动作/启停覆盖会影响最终运行规则。
- 插件锁只串行化本插件操作，不能阻止原生下载任务同时修改规则。应用前后不要并行执行原生规则更新。
- 源规则和生成规则会经过两次校验；Suricata 引擎问题、进程崩溃或系统断电无法靠文件回滚保证恢复。
- 完整规则语法仍由目标 Suricata 决定。插件不提供变量定义、外部 dataset 文件上传或多文件依赖管理。
- HTTP 内容规则需要可见的明文流量。HTTPS 需要在解密后的位置检查。

参考：[官方插件示例](https://docs.opnsense.org/development/examples/helloworld.html)、
[原生 IDS 菜单](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/IDS/Menu/Menu.xml)、
[规则部署脚本](https://github.com/opnsense/core/blob/master/src/opnsense/scripts/suricata/installRules.py)。
