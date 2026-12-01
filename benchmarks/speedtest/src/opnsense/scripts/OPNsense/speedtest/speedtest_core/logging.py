# Copyright (C) 2026 Bill Mcilhargey
# SPDX-License-Identifier: BSD-2-Clause

import syslog
import re


def write(message: str, priority: int = syslog.LOG_INFO) -> None:
    message = re.sub(r"[\x00-\x1f\x7f]+", " ", str(message)).strip()[:2048]
    syslog.openlog("speedtest", syslog.LOG_PID, syslog.LOG_LOCAL4)
    try:
        syslog.syslog(priority, message)
    finally:
        syslog.closelog()
