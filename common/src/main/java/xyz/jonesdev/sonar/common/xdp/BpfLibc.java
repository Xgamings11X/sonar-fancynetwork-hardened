/*
 * Copyright (C) 2025 Sonar Contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */
package xyz.jonesdev.sonar.common.xdp;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;

import java.util.Locale;

public interface BpfLibc extends Library {
  BpfLibc INSTANCE = Native.load("c", BpfLibc.class);

  int BPF_MAP_LOOKUP_ELEM = 1;
  int BPF_MAP_UPDATE_ELEM = 2;
  int BPF_MAP_DELETE_ELEM = 3;
  int BPF_OBJ_GET = 7;

  int BPF_ANY = 0;
  int BPF_NOEXIST = 1;
  int BPF_EXIST = 2;

  int syscall(long number, Object... args);

  static int bpf(final int cmd, final Pointer attr, final int size) {
    final String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
    final long syscallNumber;
    if (arch.equals("amd64") || arch.equals("x86_64")) {
      syscallNumber = 321L;
    } else if (arch.equals("aarch64") || arch.equals("arm64") || arch.equals("riscv64")) {
      syscallNumber = 280L;
    } else {
      throw new UnsupportedOperationException("Unsupported architecture for bpf syscall: " + arch);
    }
    return INSTANCE.syscall(syscallNumber, cmd, attr, size);
  }
}
