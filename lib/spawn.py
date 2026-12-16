"""spawn.py — Windows 隐藏控制台窗口的子进程调用辅助。

面板/恢复脚本/节点维护常由 pythonw.exe（无控制台）或开机后台任务拉起；
这种父进程调用控制台程序（netstat/tasklist/powershell/sing-box 等）时，
如果不带 CREATE_NO_WINDOW，Windows 会为子进程新建可见 conhost 黑窗并抢焦点。
这里统一把 CREATE_NO_WINDOW 或进 creationflags，保留调用方已有标志。
"""
from __future__ import annotations

import os
import subprocess

CREATE_NO_WINDOW = getattr(
    subprocess, "CREATE_NO_WINDOW", 0x08000000 if os.name == "nt" else 0)


def hidden_flags(existing=0):
    """返回带 CREATE_NO_WINDOW 的 creationflags（保留原有标志位）。"""
    return int(existing or 0) | int(CREATE_NO_WINDOW or 0)


def run(cmd, **kwargs):
    """等价 subprocess.run，但自动带隐藏窗口标志；返回码/超时/异常语义不变。"""
    existing = kwargs.pop("creationflags", 0)
    return subprocess.run(cmd, creationflags=hidden_flags(existing), **kwargs)


def Popen(cmd, **kwargs):
    """等价 subprocess.Popen，但自动带隐藏窗口标志。"""
    existing = kwargs.pop("creationflags", 0)
    return subprocess.Popen(cmd, creationflags=hidden_flags(existing), **kwargs)


def check_output(*popenargs, **kwargs):
    existing = kwargs.pop("creationflags", 0)
    return subprocess.check_output(
        *popenargs, creationflags=hidden_flags(existing), **kwargs)


def call(*popenargs, **kwargs):
    existing = kwargs.pop("creationflags", 0)
    return subprocess.call(
        *popenargs, creationflags=hidden_flags(existing), **kwargs)


def check_call(*popenargs, **kwargs):
    existing = kwargs.pop("creationflags", 0)
    return subprocess.check_call(
        *popenargs, creationflags=hidden_flags(existing), **kwargs)
