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

package xyz.jonesdev.sonar.common.service;

import lombok.experimental.UtilityClass;
import org.jetbrains.annotations.NotNull;
import xyz.jonesdev.sonar.api.Sonar;
import xyz.jonesdev.sonar.api.config.SonarConfiguration;
import xyz.jonesdev.sonar.api.update.UpdateChecker;
import xyz.jonesdev.sonar.common.cloud.XcordCloudDownloader;
import xyz.jonesdev.sonar.common.metrics.MetricsPusher;
import xyz.jonesdev.sonar.common.statistics.GlobalSonarStatistics;
import xyz.jonesdev.sonar.common.xdp.XdpBlacklistSync;

import java.sql.SQLException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

@UtilityClass
public final class ScheduledServiceManager {
  private final ScheduledExecutorService VERBOSE = createScheduledExecutor("sonar-verbose-thread");
  private final ScheduledExecutorService DB_CLEANUP = createScheduledExecutor("sonar-db-cleanup-thread");
  private final ScheduledExecutorService LOGIN_QUEUE = createScheduledExecutor("sonar-queue-thread");
  private final ScheduledExecutorService STATISTICS = createScheduledExecutor("sonar-statistics-thread");
  private final ScheduledExecutorService UPDATE_NOTIFIER = createScheduledExecutor("sonar-update-notifier");
  private final ScheduledExecutorService XCORD_CLOUD = createScheduledExecutor("sonar-xcord-cloud-thread");
  private final ScheduledExecutorService XDP_SYNC = createScheduledExecutor("sonar-xdp-sync-thread");
  private final ScheduledExecutorService METRICS_PUSH = createScheduledExecutor("sonar-metrics-push-thread");

  private @NotNull ScheduledExecutorService createScheduledExecutor(final String threadName) {
    return Executors.newSingleThreadScheduledExecutor(runnable -> {
      final Thread thread = Executors.defaultThreadFactory().newThread(runnable);
      thread.setName(threadName);
      thread.setDaemon(true);
      return thread;
    });
  }

  public void start() {
    if (Sonar.get0().getVerifiedPlayerController().getCachedDatabaseType() != SonarConfiguration.Database.Type.NONE) {
      DB_CLEANUP.scheduleAtFixedRate(() -> {
        try {
          Sonar.get0().getVerifiedPlayerController().clearOld(
            Sonar.get0().getVerifiedPlayerController().getMaximumAge(), true);
        } catch (SQLException exception) {
          Sonar.get0().getLogger().error("Error cleaning database entries!");
          exception.printStackTrace(System.err);
        }
      }, Sonar.get0().getVerifiedPlayerController().getMaximumAge(), 1L, TimeUnit.DAYS);
    }

    VERBOSE.scheduleAtFixedRate(() -> {
      // Make sure to clean up the cached statistics since we don't want to display wrong values
      GlobalSonarStatistics.cleanUpCaches();
      Sonar.get0().getAntiBot().getBlacklist().cleanUp();
      // Update the attack tracker
      Sonar.get0().getAttackTracker().checkIfUnderAttack();
      // Publish the action bar notifications
      Sonar.get0().getActionBarNotificationHandler().handleNotification();
    }, 0L, 250L, TimeUnit.MILLISECONDS);

    LOGIN_QUEUE.scheduleAtFixedRate(() -> Sonar.get0().getAntiBot().getQueue().poll(),
      1L, 1L, TimeUnit.SECONDS);

    STATISTICS.scheduleAtFixedRate(GlobalSonarStatistics::hitEverySecond,
      0L, 1L, TimeUnit.SECONDS);

    // This config setting only updates when the server is restarted
    if (Sonar.get0().getConfig().getGeneralConfig().getBoolean("general.check-for-updates")) {
      UPDATE_NOTIFIER.scheduleAtFixedRate(UpdateChecker::checkForUpdates,
        0L, 2L, TimeUnit.HOURS);
    }

    if (Sonar.get0().getConfig().getGeneralConfig().getBoolean("xcord-cloud.enabled")) {
      final int refreshInterval = Math.max(1,
        Sonar.get0().getConfig().getGeneralConfig().getInt("xcord-cloud.refresh-interval"));
      XCORD_CLOUD.scheduleAtFixedRate(XcordCloudDownloader::refreshAll,
        0L, refreshInterval, TimeUnit.MINUTES);
    }

    if (Sonar.get0().getConfig().getGeneralConfig().getBoolean("xdp.enabled")
      && XdpBlacklistSync.isEnabled()) {
      final int syncInterval = Math.max(1, Sonar.get0().getConfig().getGeneralConfig().getInt("xdp.sync-interval"));
      XDP_SYNC.scheduleAtFixedRate(XdpBlacklistSync::syncAll,
        0L, syncInterval, TimeUnit.MINUTES);
    }

    if (Sonar.get0().getConfig().getGeneralConfig().getBoolean("metrics.enabled")) {
      final int pushInterval = Math.max(1, Sonar.get0().getConfig().getGeneralConfig().getInt("metrics.push-interval"));
      METRICS_PUSH.scheduleAtFixedRate(MetricsPusher::push,
        0L, pushInterval, TimeUnit.SECONDS);
    }
  }

  public void stop() {
    DB_CLEANUP.shutdown();
    VERBOSE.shutdown();
    LOGIN_QUEUE.shutdown();
    STATISTICS.shutdown();
    UPDATE_NOTIFIER.shutdown();
    XCORD_CLOUD.shutdown();
    XDP_SYNC.shutdown();
    METRICS_PUSH.shutdown();
  }
}
