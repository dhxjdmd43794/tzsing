# 节点真实标识编辑

管理员可在入站操作菜单或入站编辑区选择“修改 NAME（认证用户名称）”，在出站卡片或“编辑代理配置”窗口选择“修改 TAG”。显示名称仍由原重命名入口管理。

NAME 编辑仅支持 UUID 身份稳定的 VLESS 用户，同步认证路由和统计用户名，不改变 UUID、共享监听器、密钥、权限、出站绑定和历史记录。NAME 在所有入站中必须唯一，不能包含控制字符或首尾空格，最长 128 个字符。

TAG 编辑保留完整代理配置及认证信息，同步路由、DNS detour、选择器、链式引用、管理记录和历史记录。TAG 必须唯一且符合原创建标签规则。`tzsing-` 为恢复系统保留前缀；系统管理的专属出站须先恢复原出站。存在目标旧管理记录时拒绝操作。

NAME 和 TAG 编辑不会因为已有管理快照分叉而失败。快照中的名称和引用同步迁移；仅对原本匹配当前配置的基线、身份或监听器校验值进行更新。已有冲突校验值保留，后续恢复操作仍拒绝使用冲突快照，避免把外部配置修改误认为可信。

两种修改均复用管理员鉴权、CSRF、预览 nonce、二次确认、持久事务回执、原子配置更新及健康失败回滚。预览不写配置；保存重启整个 sing-box。预览后的配置或管理快照变更会拒绝保存，要求刷新重试。部署新版程序不会自动重命名任何节点。

定向回归：`go test ./internal/control ./internal/server -run 'TestRename|TestCustomOutbound|TestOutbound|TestIdentity|TestExistingOutbound|TestConfigTransactions|TestUUIDDisplayRename' -count=1`。

浏览器回归复用 `TestUUIDTransactionBrowserStage` 隔离夹具，设置 `TZSING_UUID_BROWSER_STAGE` 为临时目录后运行 `scripts/test_node_identifiers.cjs`；`PLAYWRIGHT_MODULE` 可指定已安装的 Playwright 模块。所有写操作仅在夹具内执行。
