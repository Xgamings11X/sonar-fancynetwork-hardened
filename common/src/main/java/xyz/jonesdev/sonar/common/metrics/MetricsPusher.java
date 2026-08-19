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

package xyz.jonesdev.sonar.common.metrics;

import org.jetbrains.annotations.NotNull;
import xyz.jonesdev.sonar.api.Sonar;
import xyz.jonesdev.sonar.api.statistics.SonarStatistics;
import xyz.jonesdev.sonar.api.tracker.AttackTracker;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;

public final class MetricsPusher {
  private static volatile boolean enabled;

  public static void initialize() {
    enabled = Sonar.get0().getConfig().getGeneralConfig().getBoolean("metrics.enabled");
    if (enabled) {
      Sonar.get0().getLogger().info("Metrics push enabled, target: {}",
        Sonar.get0().getConfig().getGeneralConfig().getString("metrics.push-url"));
    }
  }

  public static boolean isEnabled() {
    return enabled;
  }

  public static void push() {
    if (!enabled) return;
    final String json = collectMetrics();
    final String pushUrl = Sonar.get0().getConfig().getGeneralConfig().getString("metrics.push-url");
    HttpURLConnection connection = null;
    try {
      final URL target = new URL(pushUrl);
      final boolean https = "https".equalsIgnoreCase(target.getProtocol());
      final boolean http = "http".equalsIgnoreCase(target.getProtocol());
      if (!https && !http) {
        throw new IllegalArgumentException("Metrics target must use HTTP(S)");
      }
      if (http && !InetAddress.getByName(target.getHost()).isLoopbackAddress()) {
        throw new IllegalArgumentException("Remote metrics targets must use HTTPS");
      }
      connection = (HttpURLConnection) target.openConnection();
      connection.setInstanceFollowRedirects(false);
      connection.setRequestMethod("POST");
      connection.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
      connection.setConnectTimeout(5000);
      connection.setReadTimeout(5000);
      connection.setDoOutput(true);
      try (final OutputStream os = connection.getOutputStream()) {
        os.write(json.getBytes(StandardCharsets.UTF_8));
      }
      final int code = connection.getResponseCode();
      if (code != 200) {
        Sonar.get0().getLogger().warn("Metrics push failed: HTTP {}", code);
      }
    } catch (Throwable throwable) {
      Sonar.get0().getLogger().warn("Metrics push error: {}", throwable.getMessage());
    } finally {
      if (connection != null) connection.disconnect();
    }
  }

  private static @NotNull String collectMetrics() {
    final SonarStatistics stats = Sonar.get0().getStatistics();
    final AttackTracker tracker = Sonar.get0().getAttackTracker();
    final boolean attackActive = tracker.getCurrentAttack() != null;
    final StringBuilder sb = new StringBuilder("{");
    sb.append("\"joined\":").append(stats.getTotalPlayersJoined()).append(",");
    sb.append("\"verified\":").append(stats.getTotalSuccessfulVerifications()).append(",");
    sb.append("\"failed\":").append(stats.getTotalFailedVerifications()).append(",");
    sb.append("\"attempted\":").append(stats.getTotalAttemptedVerifications()).append(",");
    sb.append("\"blacklisted\":").append(stats.getTotalBlacklistSize()).append(",");
    sb.append("\"incoming_traffic\":").append(stats.getTotalIncomingBandwidth()).append(",");
    sb.append("\"outgoing_traffic\":").append(stats.getTotalOutgoingBandwidth()).append(",");
    sb.append("\"cps\":").append(stats.getConnectionsPerSecond()).append(",");
    sb.append("\"lps\":").append(stats.getLoginsPerSecond()).append(",");
    sb.append("\"current_verifying\":").append(stats.getCurrentAttemptedVerifications()).append(",");
    sb.append("\"blacklist_size\":").append(stats.getCurrentBlacklistSize()).append(",");
    sb.append("\"verified_players\":").append(stats.getTotalPlayersVerified()).append(",");
    sb.append("\"attack_active\":").append(attackActive ? 1 : 0);
    sb.append("}");
    return sb.toString();
  }
}
