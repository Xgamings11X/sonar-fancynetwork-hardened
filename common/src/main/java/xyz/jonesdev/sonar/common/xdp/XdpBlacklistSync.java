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

import lombok.Getter;
import org.jetbrains.annotations.NotNull;
import xyz.jonesdev.sonar.api.Sonar;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Iterator;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class XdpBlacklistSync {
  @Getter
  private static volatile boolean enabled;
  private static volatile BpfMap ipBlacklistMap;
  private static final Set<String> pushedIps = ConcurrentHashMap.newKeySet();

  public static void initialize() {
    final boolean configEnabled = Sonar.get0().getConfig().getGeneralConfig().getBoolean("xdp.enabled");
    if (!configEnabled) {
      Sonar.get0().getLogger().info("XDP integration disabled by config.");
      enabled = false;
      return;
    }
    if (!System.getProperty("os.name", "").toLowerCase().contains("linux")) {
      Sonar.get0().getLogger().warn("XDP integration is only available on Linux, disabling.");
      enabled = false;
      return;
    }
    final String mapPath = Sonar.get0().getConfig().getGeneralConfig().getString("xdp.map-path");
    try {
      ipBlacklistMap = new BpfMap(mapPath, 4, 1);
      enabled = true;
      Sonar.get0().getLogger().info("XDP blacklist integration enabled (map: {}).", mapPath);
    } catch (Throwable throwable) {
      Sonar.get0().getLogger().warn("Failed to initialize XDP blacklist (map: {}): {} - falling back to application-layer blocking.",
        mapPath, throwable.getMessage());
      enabled = false;
      ipBlacklistMap = null;
    }
  }

  public static void add(final @NotNull String hostAddress) {
    if (!enabled || ipBlacklistMap == null) return;
    try {
      final byte[] key = ipToBytes(hostAddress);
      if (key == null) return;
      final byte[] value = new byte[]{1};
      if (ipBlacklistMap.update(key, value, BpfLibc.BPF_ANY)) {
        pushedIps.add(hostAddress);
      }
    } catch (Throwable throwable) {
      Sonar.get0().getLogger().warn("XDP blacklist add failed for {}: {}",
        hostAddress, throwable.getMessage());
    }
  }

  public static void syncAll() {
    if (!enabled || ipBlacklistMap == null) return;
    int synced = 0;
    int removed = 0;

    final int threshold = Sonar.get0().getConfig().getVerification().getBlacklistThreshold();
    if (threshold > 0) {
      for (final var entry : Sonar.get0().getAntiBot().getBlacklist().asMap().entrySet()) {
        if (entry.getValue() >= threshold && pushIfMissing(entry.getKey())) {
          synced++;
        }
      }
    }

    final Set<String> xcordBlacklist = Sonar.get0().getAntiBot().getXcordBlacklist();
    if (xcordBlacklist != null) {
      for (final String ip : xcordBlacklist) {
        if (pushIfMissing(ip)) synced++;
      }
    }

    // Remove only entries that are no longer present in either source. This avoids allocating a
    // second attacker-sized HashSet and avoids rewriting unchanged kernel-map entries every sync.
    final Iterator<String> it = pushedIps.iterator();
    while (it.hasNext()) {
      final String ip = it.next();
      final Integer score = Sonar.get0().getAntiBot().getBlacklist().getIfPresent(ip);
      final boolean local = threshold > 0 && score != null && score >= threshold;
      final boolean cloud = xcordBlacklist != null && xcordBlacklist.contains(ip);
      if (!local && !cloud) {
        final byte[] key = ipToBytes(ip);
        if (key != null && ipBlacklistMap.delete(key)) removed++;
        it.remove();
      }
    }

    Sonar.get0().getLogger().info("XDP blacklist sync: {} new IPs synced, {} removed.", synced, removed);
  }

  private static boolean pushIfMissing(final @NotNull String ip) {
    if (pushedIps.contains(ip)) return false;
    final byte[] key = ipToBytes(ip);
    if (key == null) return false;
    if (!ipBlacklistMap.update(key, new byte[]{1}, BpfLibc.BPF_ANY)) return false;
    return pushedIps.add(ip);
  }

  private static byte[] ipToBytes(final @NotNull String hostAddress) {
    try {
      final InetAddress addr = InetAddress.getByName(hostAddress);
      if (!(addr instanceof Inet4Address)) {
        return null;
      }
      return addr.getAddress();
    } catch (Exception e) {
      return null;
    }
  }
}
