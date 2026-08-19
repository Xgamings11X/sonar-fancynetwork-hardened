/*
 * Copyright (C) 2025 Sonar Contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package xyz.jonesdev.sonar.common.xdp;

import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import lombok.Getter;
import org.jetbrains.annotations.NotNull;
import xyz.jonesdev.sonar.api.Sonar;

import java.nio.charset.StandardCharsets;

public final class BpfMap {
  @Getter
  private final int fd;
  @Getter
  private final int keySize;
  @Getter
  private final int valueSize;
  private final String mapPath;

  public BpfMap(final @NotNull String mapPath, final int keySize, final int valueSize) {
    this.mapPath = mapPath;
    this.keySize = keySize;
    this.valueSize = valueSize;
    this.fd = openPinnedMap(mapPath);
    if (fd < 0) {
      throw new IllegalStateException("Failed to open BPF map: " + mapPath);
    }
    Sonar.get0().getLogger().info("Opened BPF map {} (fd={})", mapPath, fd);
  }

  private static int openPinnedMap(final @NotNull String path) {
    final byte[] pathBytes = (path + "\0").getBytes(StandardCharsets.UTF_8);
    try (final Memory attr = new Memory(16);
         final Memory pathMem = new Memory(pathBytes.length)) {
      attr.clear();
      pathMem.write(0, pathBytes, 0, pathBytes.length);
      attr.setLong(0, Pointer.nativeValue(pathMem));
      attr.setInt(8, 0);
      attr.setInt(12, 0);

      final int ret = BpfLibc.bpf(BpfLibc.BPF_OBJ_GET, attr, 16);
      if (ret < 0) {
        final int errno = Native.getLastError();
        Sonar.get0().getLogger().error("BPF_OBJ_GET failed for {}: errno={}", path, errno);
        return -1;
      }
      return ret;
    }
  }

  public boolean update(final @NotNull byte[] key, final @NotNull byte[] value, final int flags) {
    if (key.length != keySize || value.length != valueSize) {
      throw new IllegalArgumentException("key/value size mismatch");
    }
    try (final Memory attr = new Memory(32);
         final Memory keyMem = new Memory(keySize);
         final Memory valueMem = new Memory(valueSize)) {
      attr.clear();
      keyMem.write(0, key, 0, keySize);
      valueMem.write(0, value, 0, valueSize);
      attr.setInt(0, fd);
      attr.setLong(8, Pointer.nativeValue(keyMem));
      attr.setLong(16, Pointer.nativeValue(valueMem));
      attr.setLong(24, flags);
      final int ret = BpfLibc.bpf(BpfLibc.BPF_MAP_UPDATE_ELEM, attr, 32);
      if (ret < 0) {
        final int errno = Native.getLastError();
        Sonar.get0().getLogger().warn("BPF_MAP_UPDATE_ELEM failed: errno={}", errno);
        return false;
      }
      return true;
    }
  }

  public boolean delete(final @NotNull byte[] key) {
    if (key.length != keySize) {
      throw new IllegalArgumentException("key size mismatch");
    }
    try (final Memory attr = new Memory(32);
         final Memory keyMem = new Memory(keySize)) {
      attr.clear();
      keyMem.write(0, key, 0, keySize);
      attr.setInt(0, fd);
      attr.setLong(8, Pointer.nativeValue(keyMem));
      attr.setLong(16, 0);
      attr.setLong(24, 0);
      final int ret = BpfLibc.bpf(BpfLibc.BPF_MAP_DELETE_ELEM, attr, 32);
      return ret >= 0;
    }
  }

  public boolean contains(final @NotNull byte[] key) {
    if (key.length != keySize) {
      throw new IllegalArgumentException("key size mismatch");
    }
    try (final Memory attr = new Memory(32);
         final Memory keyMem = new Memory(keySize);
         final Memory valueMem = new Memory(valueSize)) {
      attr.clear();
      keyMem.write(0, key, 0, keySize);
      attr.setInt(0, fd);
      attr.setLong(8, Pointer.nativeValue(keyMem));
      attr.setLong(16, Pointer.nativeValue(valueMem));
      attr.setLong(24, 0);
      final int ret = BpfLibc.bpf(BpfLibc.BPF_MAP_LOOKUP_ELEM, attr, 32);
      return ret >= 0;
    }
  }
}
