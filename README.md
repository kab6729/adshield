# 汐屿（Xiyu）

一只小岛。Android 上的本地 DNS 广告拦截（无 root）。第一版只做一件事：**把 DNS 查询接管过来，命中规则就回 NXDOMAIN。**

> 名字：汐是晚潮，把广告冲走；屿是只有你自己能上的小岛。

## 怎么跑起来

### 路线 A：GitHub Actions 自动编译（推荐，手机没环境也能出 APK）

1. 在 GitHub 建一个空仓库，把本目录推上去。
2. 推送后 Actions 会自动跑 `build.yml`，成功后在 run 页面下载 `adshield-debug-apk`。
3. 解压出 `app-debug.apk`，装到手机。

### 路线 B：Android Studio

用 Studio 打开 `adshield/` 目录，等 Gradle 同步完，点 Run。

### 路线 C：命令行

```bash
gradle :app:assembleDebug
```

## 用了什么

- Kotlin + Jetpack Compose（Material 3）
- `VpnService`：只 `addRoute` 一个 `/32`，所以**只有 DNS 流量进隧道**，不需要用户态 TCP/IP 栈
- 自己解析 IPv4/UDP/DNS，命中规则时伪造 NXDOMAIN 应答
- 规则存在 `filesDir` 的两个文本文件里，加载成后缀集合（查一次 O(标签数)）

## 已验证的设计依据

- 只路由 DNS 的做法与 `julian-klode/dns66` 一致（它 `addAddress("192.0.2.1",24)`、`addDnsServer(alias)`、`addRoute(alias,32)`）
- 后台服务在 Android 14+ 需要 `foregroundServiceType`，这里用 `specialUse` + 子类型说明
- 侧载应用在 Android 13+ 开无障碍/受限权限需要手动放行

## 已知限制

- 系统「私人 DNS」开着会绕过本应用（要改成自动/关闭）
- App 自带 DoH 的解析拦不到
- 与正片同域名的视频贴片广告拦不到
- 只处理 IPv4 的 DNS 查询，IPv6 隧道没做
- 没有规则订阅更新（下一步）

## 验收清单

- [ ] CI 里 3 组单元测试全绿（域名边界、DNS 报文、IP/UDP 组包）
- [ ] 开关打开后，通知栏出现常驻通知，首页显示「DNS 过滤运行中」
- [ ] `dig ad.doubleclick.net`（或浏览器访问）解析失败
- [ ] `baidu.com` / `github.com` 正常打开
- [ ] 拦截记录出现在首页「最近拦截」
- [ ] 关闭开关后一切恢复正常
- [ ] 杀进程/切网络后能重新开启

## 路线图

- M2：规则订阅（anti-AD / StevenBlack hosts）、白名单、分应用、Room 持久化
- M3：无障碍「跳过广告」模块（参考 GKD 的选择器 + 订阅规则模式）
