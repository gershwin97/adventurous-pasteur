# 完整方案：Passkey 登录 + 唯一授权设备绑定 + 系统 caBLE Proximity

仓库：gershwin97/adventurous-pasteur
版本：定稿（2026-12-12 审核通过后实施）
实施分支：`feature/dual-signature-device-binding`（新建，不动现有分支）

---

## 1. 需求本质

在 Windows / Mac 浏览器上用 passkey 登录；passkey 必须与唯一授权设备绑定；每次登录必须进行 proximity check。方案同时适用于 iOS 与 Android authenticator（本期只实现 iOS 代码，浏览器与后端必须跨平台兼容）。

## 2. 方案概要

三重条件同时成立才登录成功：

1. **同步 passkey**（iCloud Keychain / Google Password Manager）证明账号持有人；
2. **唯一授权设备签名**（手机 Secure Enclave / StrongBox 里的不可导出设备私钥）证明唯一授权设备在场批准；
3. **系统 caBLE proximity**（跨设备 hybrid 仪式时由系统 FIDO 完成）证明手机物理在场。

passkey 与授权设备成对注册、成对吊销。passkey 同步到任何其它设备，单独都不能登录。

## 3. 已定决策

| 事项 | 结论 |
|---|---|
| 授权设备数量 | 严格 1 台（跨 iOS/Android），新绑定自动吊销旧设备 |
| Proximity | 依赖系统 caBLE，不自研 BLE |
| 无授权设备 | 拒绝登录，后端返回明确错误码，前端显示原因 |
| 恢复 | 重新注册 passkey + 重新绑定设备（成对替换，旧对一并吊销）；恢复码/已登录会话仅作发起门禁 |
| 存储 | JSON 文件（PoC） |
| 模拟器旁路 | 保留，仅 `ALLOW_SIMULATED_BLE=true` 时启用，默认关 |
| 旧 BLE 代码 | 归档到仓库 `archive/ble-proximity/`（含说明文档），不直接删除 |
| 防盲批 | 数字匹配码：浏览器显示 2 位数字，App 选对相同数字才能批准 |
| Android | 本期不写 Android 代码；浏览器/后端按第 10 节兼容约束实现 |

## 4. 授权形态：全部跨设备，全部在手机 App 完成

本方案不存在本机仪式授权：桌面浏览器（Windows/Mac）只负责发起登录、显示二维码与数字码、展示结果；**全部授权动作都在手机 App（authenticator）完成**——passkey 断言经系统 hybrid 仪式由手机完成（caBLE proximity 随之每次发生），设备批准签名在 App 内完成。

由此约束：
- 登录/注册选项带 `hints: ["hybrid"]`、`allowCredentials[].transports: ["hybrid"]`，浏览器只呈现跨设备流程。
- 桌面机不持有、不使用本地 passkey 副本；即使云端同步使桌面机存在副本，本方案也不走本机仪式（Mac 需关同账号 iCloud 钥匙串同步或用独立账号，避免浏览器提供本机选项造成混淆）。
- 用户动作顺序：手机相机扫系统 hybrid 二维码完成 passkey 仪式 → App 内扫会话二维码、选数字码、生物识别批准。后续优化可用推送唤起 App 批准，省去第二次扫码，本期不做。

残余风险：服务端无法从签名数据判定仪式走 hybrid 还是本机，proximity 保证靠上述部署约束 + 浏览器引导，不是密码学强制；设备签名绑定不受此影响。

## 5. 架构

```
浏览器 (RP 网页)                后端 (RP server, 任意服务器)            手机 (唯一授权设备)
─────────────────              ──────────────────────────            ───────────────────
请求登录选项 ─────────────────▶ 生成 C1 (WebAuthn challenge)
                               生成 C2 (设备挑战) + sessionId/PSK
                               生成数字匹配码 (2位)
显示二维码 + 数字码 ◀─────────── 返回选项与会话信息
navigator.credentials.get() ──▶ 系统 FIDO 仪式 (同步 passkey;
                                 hybrid 时系统 caBLE 做 proximity)
提交 passkey assertion ───────▶ 验签名/UV/origin，置 passkeyOk
                               等待设备批准 (TTL 120s)
                               ◀── WS 隧道: device-approval
                                   设备私钥签名 + 真机证明
                                   (用户已选对数字码 + 生物识别)
                               验设备签名/绑定/时效/防重放
◀── 登录成功 session ────────── 全部校验通过才发放
    或明确错误码
```

组件：
- **浏览器端**：纯网页，WebAuthn 注册/登录、二维码与数字码、三段状态、错误码展示。文案平台中立。
- **后端**：Node/Express，WebAuthn RP、WS 隧道、JSON 存储、真机证明校验、会话状态机。可部署云端/Windows/Linux，不依赖 macOS 与蓝牙。
- **手机 App**：iOS 本期实现（SE 设备密钥、App Attest、扫码批准）；Android 后续按同一协议实现。
- **模拟器**：网页模拟手机，软件密钥模拟设备签名，仅开发开关开启时可用。

## 6. 密钥体系

| 密钥 | 位置 | 性质 |
|---|---|---|
| Passkey 私钥 | iCloud Keychain / Google Password Manager（同步） | 身份因子，可同步，单独不可信 |
| 设备私钥 | iPhone Secure Enclave / Android StrongBox·TEE，P-256，生物识别保护 | 设备因子，不可导出、不同步、恢复出厂失效 |
| 真机证明 | iOS App Attest / Android Play Integrity + Key Attestation | 证明真机 + 真 App |
| 会话 PSK | 浏览器生成，二维码传递 | 隧道 AES-256-GCM 加密 |
| 恢复码 | 注册时生成，服务端只存哈希 | 一次性，发起重新注册的门禁 |

## 7. 流程

### 7.1 首次注册（passkey + 设备成对）

1. 浏览器发起注册：后端建账号占位，返回 WebAuthn 注册选项 + 设备绑定会话（二维码）。
2. 用户在手机上完成 passkey 注册仪式（platform authenticator，residentKey/UV required，attestation direct，记录 AAGUID 与 BE/BS）。
3. 手机 App 扫码：生成设备密钥、真机证明注册，公钥与证明经隧道提交，后端校验后绑定为唯一授权设备。
4. 后端生成一次性恢复码，用户离线保存（服务端只存哈希）。
5. 任一步失败整对不生效。

### 7.2 登录（双签名）

1. 后端生成 C1、C2、sessionId/PSK、数字匹配码，会话 TTL 120 秒，全部一次性。
2. 浏览器并行：系统 passkey 仪式（hybrid，系统做 proximity）+ 显示二维码/数字码。
3. App 扫码连隧道，显示 origin、账号、时间；用户选对数字码并通过生物识别后，设备私钥签名：
   `sig = Sign(SHA-256("device-approval/v1" ‖ C1 ‖ C2 ‖ sessionId ‖ origin ‖ timestamp))`
   附真机证明 assertion（同一摘要），经隧道发送。
4. 后端校验：passkey assertion 有效（签名、C1、origin、UV=1、credential 未吊销）；设备签名有效（绑定公钥、C2 未用过、时间戳 ±120s、origin 一致、设备 active、数字码匹配）；真机证明有效（计数器单调递增）。
5. 全过发 session；否则返回明确错误码（见第 9 节），前端显示原因。

设备签名覆盖 C1，两份证明不可拆分重组到不同仪式；覆盖 origin/sessionId 防跨站跨会话中继；数字匹配防盲批。

### 7.3 恢复（重新注册）

1. 门禁：输入恢复码，或在已登录会话中发起。
2. 走 7.1 全流程生成新 passkey + 新设备密钥。
3. 成功瞬间原子替换：旧 credential、旧设备同时吊销，旧恢复码作废并生成新恢复码。
4. 旧 passkey 即使仍在云端同步，服务端已不认；旧设备签名同样拒绝。

### 7.4 吊销

已登录会话可吊销授权设备（连同配对 passkey），即时生效，进行中的登录会话作废，回到未注册状态。

## 8. 数据模型（JSON 文件）

- users：userId, username, createdAt
- credentials：credentialId, userId, publicKey, signCount, be, bs, aaguid, transports, status
- devices：deviceId, userId, platform(ios/android), publicKey, attestationType, securityLevel, name, model, status, createdAt, revokedAt
- recoveryCodes：userId, codeHash, usedAt
- sessions（内存）：sessionId, userId, c1, c2, matchCode, passkeyOk, deviceOk, expiresAt
- 约束：每账号至多 1 条 active credential + 1 台 active device，成对创建/吊销。

## 9. 接口与错误码

| 接口 | 用途 |
|---|---|
| POST /api/register/options | 注册选项 + 设备绑定会话 |
| POST /api/register/verify | 验 passkey 注册 + 设备绑定，成对落库，返回恢复码 |
| POST /api/auth/login-options | C1 + C2 + sessionId/PSK + 数字码（含 hybrid hints/transports） |
| POST /api/auth/verify-assertion | 验 passkey，置 passkeyOk，等待设备批准 |
| WS 事件 device-approval | App 提交设备签名 + 真机证明 |
| GET /api/auth/session-status | 前端获取登录结果与错误码 |
| POST /api/recover/options | 门禁后发起重新注册 |
| POST /api/devices/revoke | 吊销设备（连同配对 passkey） |

错误码：`NO_AUTHORIZED_DEVICE`、`DEVICE_APPROVAL_REQUIRED`、`DEVICE_APPROVAL_TIMEOUT`、`DEVICE_REVOKED`、`DEVICE_SIGNATURE_INVALID`、`MATCH_CODE_MISMATCH`、`RECOVERY_CODE_INVALID`。

## 10. 跨平台兼容约束（浏览器 + 后端，本期硬性要求）

1. 协议平台无关：二维码 token、WS 事件、device-approval 载荷、错误码、数字匹配共用同一 schema，带 `v: 1` 与 `platform: "ios" | "android"`。
2. 签名格式统一：P-256 ECDSA + SHA-256；公钥 SPKI DER base64url；签名 raw `r‖s` 64 字节（Android DER 由 App 端转换），后端只验一种格式。
3. 真机证明分发：attestationType ∈ {app-attest, play-integrity, key-attestation}，securityLevel ∈ {secure-enclave, strongbox, tee}；后端校验器按类型分发，Android 校验器本期预留接口与数据结构，不实现。
4. 浏览器 UI 文案平台中立（「授权设备/手机」），流程不假设 authenticator 平台。
5. 严格 1 台跨平台：iOS/Android 互换即吊销旧机、成对重新注册。
6. 后端测试含 mock Android enrollment/approval 载荷。
7. 无 GMS 降级预留：attestation 可仅 key-attestation，passkey 来源不写死。

Android 对等能力（后续实施）：Google Password Manager 同步 passkey、系统 caBLE hybrid、Keystore StrongBox/TEE 设备密钥、Play Integrity + Key Attestation。注意国行无 GMS 机型缺 Google Password Manager 与 Play Integrity，需降级方案；StrongBox 仅部分机型，TEE 兜底。

## 11. 各端改动清单（本期）

**后端 poc-stuck-backend**
- JSON 存储层、设备/恢复码模型、App Attest 校验、双签名会话状态机、错误码、hybrid hints/transports。
- 移除 BLE 扫描与 proximity 逻辑 → 归档。
- 测试：成对注册、双签名登录成功、仅 passkey 被拒（错误码）、错设备签名被拒、重放被拒、重新注册后旧对全拒、恢复码流程、mock Android 载荷。

**浏览器 browser/**
- 真 WebAuthn 注册/登录（hybrid 引导）、二维码+数字码、三段状态、错误码文案、恢复入口、平台中立文案。

**iOS mobile/ios**
- 新增 DeviceKeyManager（SE 密钥）、AppAttestManager、批准页（origin/账号/数字匹配/Face ID）。
- 移除 BLEAdvertiser → 归档，更新 Xcode 工程引用与 ContentView。
- Entitlements 增加 App Attest。

**模拟器 mobile/simulator**
- 软件密钥模拟设备批准，受 `ALLOW_SIMULATED_BLE` 开关控制。

**归档 archive/ble-proximity/**
- ble_scanner.swift、BLEAdvertiser.swift、后端 proximity 逻辑摘录、README（原设计、移除原因、恢复方法）。

**文档**
- 本文档入仓 docs/dual-signature-device-binding.md；walkthrough 中 BLE 章节改为指向归档。

## 12. 安全要点

- C1/C2/sessionId/数字码服务端生成、一次性、TTL 120s；C2 用后销毁防重放。
- 设备签名与真机证明共用摘要，防挪用；证明计数器防克隆 App。
- 隧道 PSK 加密之上再叠设备签名，隧道被攻破也伪造不了批准。
- 批准页明示 origin/账号 + 数字匹配，防诱导盲批。
- 恢复码只存哈希、一次性、使用即告警；重新注册原子替换旧对。
- 日志记录 BE/BS、deviceId、platform、错误码，可审计。

不防范围：授权设备被盗且能通过生物识别、云账号与授权设备同时被控、服务端被攻陷篡改绑定关系、第 4 节所述桌面机持有本地副本时绕过 proximity。

## 13. 实施分期

1. 后端：存储、接口、状态机、App Attest 校验、测试（模拟器先行）。
2. 浏览器：WebAuthn 仪式 + UI 状态与错误码。
3. iOS：SE 密钥 + App Attest + 批准页；BLE 移除并归档。
4. 联调：真机注册/登录、passkey 同步到第二台设备验证单独不能登录、重新注册恢复、吊销演练、Windows 与 Mac（满足第 4 节前提）各验一遍 hybrid proximity。
5. 文档与归档收尾，推分支待合并。

## 14. 未验证项（实施后需真机确认）

- iOS 代码在本环境无法编译，需 Xcode 真机验证（SE 密钥、App Attest、entitlements）。
- App Attest 与 Apple 服务器的真实校验链。
- iCloud/Google passkey 跨设备 hybrid 仪式的实际体验。
