# Linux eBPF 隐匿路径（对应教程阶段三）

两个独立程序，分别处理进程枚举与连接枚举：

| 文件 | 挂载点 | 作用 |
|---|---|---|
| `getdents64.bpf.c` | `tp/syscalls/sys_enter_getdents64`、`sys_exit_getdents64` | 在 exit 路径扫描 `linux_dirent64` 缓冲；命中 `hidden_name` 时把当前项 `d_reclen` 并入前一项，`ps`/`top`/`ls /proc` 跳过该 PID |
| `sock_diag.bpf.c` | `kprobe/netlink_recvmsg`、`kretprobe/netlink_recvmsg` | 在 `NETLINK_INET_DIAG` 转储返回后扫描 `nlmsghdr` 链；命中 `target` 时执行 `A.nlmsg_len += NLMSG_ALIGN(B.nlmsg_len)`，`NLMSG_NEXT` 从 A 直接跳到 C |
| `loader.c` | — | libbpf 加载器：加载两个对象、挂载 tracepoint/kprobe、写入 map |
| `load.sh` | — | 用 clang 编译 BPF 对象、gcc 编译加载器 |

## 构建与运行

```bash
sudo apt-get install -y clang libbpf-dev gcc   # 需要 bpf 目标的 clang 与 libbpf 头文件
./load.sh

# 隐藏 PID 1234（getdents64）
sudo ./loader . 1234

# 隐藏 inode=98765 或目的端口 4444 的连接（NETLINK_SOCK_DIAG）
sudo ./loader . 0 98765 4444
```

`loader` 会常驻（`pause()`），Ctrl-C 退出后 link 释放、隐藏失效。

## Map 语义

- `hidden_name`（ARRAY，1 项，key 0）：`char[16]`，十进制 PID 字符串（如 `"1234"`）。
- `target`（ARRAY，1 项，key 0）：`{ u32 inode; u32 dport; }`，`dport` 为网络字节序；全 0 表示不启用。

## 可观测点

- `bpftool prog list` / `bpftool map list` 可枚举已加载程序与 map——隐藏行为本身会暴露。
- 已知 PID 直接访问 `/proc/<pid>` 仍可达（只改目录枚举）。
- 两个程序是独立路径：只挂 `getdents64` 时 `ss` 仍会列出连接。
- 边界情况：目录项/消息位于缓冲首项时没有“前一项”可合并，该项保持可见。
- `sock_diag` 依赖 `netlink_recvmsg` 的 `struct msghdr` 偏移（x86_64 下 `msg_iov` 位于 +16）与 `inet_diag_msg` 偏移（inode +84、dport +22，均为相对 `nlmsghdr` 起始）。

## 验证状态

当前环境未安装 clang / libbpf，且 WSL 中 `kernel.unprivileged_bpf_disabled=2`、非 root，因此：

- 源码与脚本：已交付。
- 编译（`load.sh`）：NOT RUN。
- 加载与行为验证（`bpftool`、`ps`/`ss` 对照）：NOT RUN。

在具备 clang + libbpf + root 的主机上按上述命令构建并验证。
