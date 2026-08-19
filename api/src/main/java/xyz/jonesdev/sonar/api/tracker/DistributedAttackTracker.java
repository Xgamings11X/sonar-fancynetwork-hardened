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

package xyz.jonesdev.sonar.api.tracker;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.jetbrains.annotations.NotNull;

import java.net.InetAddress;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

/**
 * Tracks identity churn independently of a single IP address.
 *
 * <p>This is intentionally a pressure signal, not a blacklist. A distributed attack can rotate
 * both IP addresses and usernames, so per-IP rate limiting alone cannot detect it. The caches are
 * strictly bounded to keep attacker-controlled cardinality from becoming a heap-exhaustion vector.</p>
 */
public final class DistributedAttackTracker {
  private static final int WINDOW_SECONDS = 60;
  private static final long MAX_IDENTITIES = 65_536L;

  private final Cache<String, Boolean> recentIps = boundedCache();
  private final Cache<String, Boolean> recentNames = boundedCache();
  private final Cache<Long, Boolean> recentPairs = Caffeine.newBuilder()
    .maximumSize(MAX_IDENTITIES)
    .expireAfterWrite(WINDOW_SECONDS, TimeUnit.SECONDS)
    .build();
  private final Cache<Long, Boolean> recentFailedPairs = Caffeine.newBuilder()
    .maximumSize(MAX_IDENTITIES)
    .expireAfterWrite(WINDOW_SECONDS, TimeUnit.SECONDS)
    .build();

  private final LongAdder attempts = new LongAdder();

  private static Cache<String, Boolean> boundedCache() {
    return Caffeine.newBuilder()
      .maximumSize(MAX_IDENTITIES)
      .expireAfterWrite(WINDOW_SECONDS, TimeUnit.SECONDS)
      .build();
  }

  public void observe(final @NotNull InetAddress address, final @NotNull String username) {
    final String ip = address.getHostAddress();
    final String normalizedName = username.toLowerCase(Locale.ROOT);

    attempts.increment();
    recentIps.asMap().putIfAbsent(ip, Boolean.TRUE);
    recentNames.asMap().putIfAbsent(normalizedName, Boolean.TRUE);
    recentPairs.asMap().putIfAbsent(pairHash(ip, normalizedName), Boolean.TRUE);
  }

  public void recordFailure(final @NotNull InetAddress address, final @NotNull String username) {
    final String ip = address.getHostAddress();
    final String normalizedName = username.toLowerCase(Locale.ROOT);
    recentFailedPairs.asMap().putIfAbsent(pairHash(ip, normalizedName), Boolean.TRUE);
  }

  /**
   * Returns true when there is enough unique IP+username churn to justify attack-mode verification.
   * This method deliberately does not blacklist anyone by itself.
   */
  public boolean isUnderPressure(final int baseThreshold) {
    final long uniqueIps = recentIps.estimatedSize();
    final long uniqueNames = recentNames.estimatedSize();
    final long uniquePairs = recentPairs.estimatedSize();

    // Defaults (baseThreshold=8): 64 unique IPs + 64 unique names + 96 unique pairs in 60 seconds.
    // Fast/burst floods are already detected by the normal per-second tracker and bounded queue.
    // This longer window is specifically for distributed slow attacks that deliberately remain
    // below the per-second threshold while rotating both network and account identity.
    final long identityThreshold = Math.max(64L, (long) baseThreshold * 8L);
    final long pairThreshold = Math.max(96L, (long) baseThreshold * 12L);

    final long recentFailures = recentFailedPairs.estimatedSize();
    final long failureIdentityThreshold = Math.max(16L, (long) baseThreshold * 2L);

    final boolean rawIdentityChurn = uniqueIps >= identityThreshold
      && uniqueNames >= identityThreshold
      && uniquePairs >= pairThreshold;
    final boolean failedIdentityChurn = uniqueIps >= failureIdentityThreshold
      && uniqueNames >= failureIdentityThreshold
      && recentFailures >= failureIdentityThreshold;

    return rawIdentityChurn || failedIdentityChurn;
  }

  public long getUniqueIps() {
    return recentIps.estimatedSize();
  }

  public long getUniqueNames() {
    return recentNames.estimatedSize();
  }

  public long getUniquePairs() {
    return recentPairs.estimatedSize();
  }

  public long getAttempts() {
    return attempts.sum();
  }

  public long getRecentFailedPairs() {
    return recentFailedPairs.estimatedSize();
  }

  /**
   * Produces a compact 64-bit key without retaining an attacker-controlled concatenated String.
   * This is not used for authentication or cryptography; collisions only make the heuristic more
   * conservative because two pairs can collapse into one tracked entry.
   */
  static long pairHash(final @NotNull String ip, final @NotNull String name) {
    long hash = 0xcbf29ce484222325L;
    for (int i = 0; i < ip.length(); i++) {
      hash ^= ip.charAt(i) & 0xffL;
      hash *= 0x100000001b3L;
    }
    hash ^= 0xffL;
    hash *= 0x100000001b3L;
    for (int i = 0; i < name.length(); i++) {
      hash ^= name.charAt(i) & 0xffL;
      hash *= 0x100000001b3L;
    }
    return hash;
  }
}
