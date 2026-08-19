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

package xyz.jonesdev.sonar.common.verification;

import lombok.RequiredArgsConstructor;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import xyz.jonesdev.sonar.api.Sonar;
import xyz.jonesdev.sonar.api.antibot.SonarUser;
import xyz.jonesdev.sonar.api.antibot.protocol.ProtocolVersion;
import xyz.jonesdev.sonar.api.database.model.VerifiedPlayer;
import xyz.jonesdev.sonar.api.event.impl.UserBlacklistedEvent;
import xyz.jonesdev.sonar.api.event.impl.UserVerifyFailedEvent;
import xyz.jonesdev.sonar.api.event.impl.UserVerifySuccessEvent;
import xyz.jonesdev.sonar.api.timer.PlayerClock;
import xyz.jonesdev.sonar.api.timer.TransactionSequencer;
import xyz.jonesdev.sonar.common.netty.MinecraftVarInt21FrameDecoder;
import xyz.jonesdev.sonar.common.netty.MinecraftVarIntLengthEncoder;
import xyz.jonesdev.sonar.common.protocol.SonarPacketDecoder;
import xyz.jonesdev.sonar.common.protocol.SonarPacketEncoder;
import xyz.jonesdev.sonar.common.protocol.SonarPacketListener;
import xyz.jonesdev.sonar.common.protocol.packets.play.TransferPacket;
import xyz.jonesdev.sonar.common.statistics.GlobalSonarStatistics;
import xyz.jonesdev.sonar.common.util.ProtocolUtil;
import xyz.jonesdev.sonar.common.xdp.XdpBlacklistSync;
import xyz.jonesdev.sonar.common.util.exception.QuietDecoderException;

import java.util.concurrent.ThreadLocalRandom;

@RequiredArgsConstructor
public abstract class VerificationHandler implements SonarPacketListener {
  protected final SonarUser user;

  protected static ThreadLocalRandom random() {
    return ThreadLocalRandom.current();
  }

  protected final TransactionSequencer transactionSequencer() {
    return user.getTransactionSequencer();
  }

  protected final PlayerClock playerClock() {
    return user.getPlayerClock();
  }

  protected final void finishVerification() {
    GlobalSonarStatistics.totalSuccessfulVerifications.incrementAndGet();

    // Add verified player to the database
    Sonar.get0().getVerifiedPlayerController().add(new VerifiedPlayer(
      user.getFingerprint(), user.getLoginTimer().getStart()));

    // Call the VerifySuccessEvent for external API usage
    Sonar.get0().getEventManager().publish(new UserVerifySuccessEvent(user));

    // If enabled, transfer the player back to the origin server.
    // This feature was introduced by Mojang in Minecraft version 1.20.5.
    if (user.getProtocolVersion().greaterThanOrEquals(ProtocolVersion.MINECRAFT_1_20_5)
      && Sonar.get0().getConfig().getGeneralConfig().getBoolean("verification.transfer.enabled")) {
      // Use the original handshake hostname if configured and available (for forced hosts / proxy setups),
      // otherwise fall back to the configured destination host.
      final String hostname = sanitizeTransferHost(user.getHostname());
      final boolean useHandshake = Sonar.get0().getConfig().getGeneralConfig()
        .getBoolean("verification.transfer.use-handshake-hostname");
      final String configuredHost = sanitizeTransferHost(
        Sonar.get0().getConfig().getGeneralConfig().getString("verification.transfer.destination-host"));
      final String destinationHost = useHandshake && hostname != null ? hostname : configuredHost;
      final int destinationPort = Sonar.get0().getConfig().getGeneralConfig().getInt("verification.transfer.destination-port");
      if (destinationHost == null || destinationPort < 1 || destinationPort > 65535) {
        Sonar.get0().getLogger().warn("Invalid verification transfer destination; falling back to normal reconnect.");
        user.disconnect(Sonar.get0().getConfig().getVerification().getVerificationSuccess());
        return;
      }
      final TransferPacket transferPacket = new TransferPacket(destinationHost, destinationPort);
      // Send the transfer packet to the player (and close the channel if on Java Edition)
      if (user.isGeyser()) {
        final var channel = user.channel();
        if (channel.isActive()) {
          // Do not tear down the encoding pipeline until the transfer packet has actually traversed it.
          // The completion listener executes on Netty's event loop, avoiding an off-thread removal race.
          channel.writeAndFlush(transferPacket).addListener(future -> {
            final var pipeline = channel.pipeline();
            removeIfPresent(pipeline, SonarPacketDecoder.class);
            removeIfPresent(pipeline, SonarPacketEncoder.class);
            removeIfPresent(pipeline, MinecraftVarInt21FrameDecoder.class);
            removeIfPresent(pipeline, MinecraftVarIntLengthEncoder.class);
          });
        }
      } else {
        ProtocolUtil.closeWith(user.channel(), user.getProtocolVersion(), transferPacket);
      }
    } else {
      // Disconnect player with the verification success message
      user.disconnect(Sonar.get0().getConfig().getVerification().getVerificationSuccess());
    }

    Sonar.get0().getLogger().info(
      Sonar.get0().getConfig().getMessagesConfig().getString("verification.logs.successful")
        .replace("<username>", user.getUsername())
        .replace("<time-taken>", user.getLoginTimer().toString()));
  }

  private static void removeIfPresent(final io.netty.channel.ChannelPipeline pipeline,
                                      final Class<? extends io.netty.channel.ChannelHandler> type) {
    final io.netty.channel.ChannelHandler handler = pipeline.get(type);
    if (handler != null) pipeline.remove(handler);
  }


  private static @Nullable String sanitizeTransferHost(final @Nullable String raw) {
    if (raw == null) return null;
    final int nul = raw.indexOf('\0');
    final String host = (nul >= 0 ? raw.substring(0, nul) : raw).trim();
    if (host.isEmpty() || host.length() > 255) return null;
    for (int i = 0; i < host.length(); i++) {
      final char c = host.charAt(i);
      if (Character.isISOControl(c) || Character.isWhitespace(c) || c == '/' || c == '\\') {
        return null;
      }
    }
    return host;
  }

  protected final void fail(final @NotNull String reason) {
    GlobalSonarStatistics.totalFailedVerifications.incrementAndGet();
    Sonar.get0().getAttackTracker().getDistributedAttackTracker()
      .recordFailure(user.getInetAddress(), user.getUsername());

    user.disconnect(Sonar.get0().getConfig().getVerification().getVerificationFailed());

    final boolean shouldLog = Sonar.get0().getAttackTracker().getCurrentAttack() == null
      || Sonar.get0().getConfig().getVerification().isLogDuringAttack();

    if (shouldLog) {
      Sonar.get0().getLogger().info(
        Sonar.get0().getConfig().getMessagesConfig().getString("verification.logs.failed")
          .replace("<username>", user.getUsername())
          .replace("<ip>", Sonar.get0().getConfig().formatAddress(user.getInetAddress()))
          .replace("<protocol>", user.getProtocolVersion().getName())
          .replace("<reason>", reason));
    }

    // Call the VerifyFailedEvent for external API usage
    Sonar.get0().getEventManager().publish(new UserVerifyFailedEvent(user, reason));

    // Use a label, so we can easily add more code beneath this method in the future
    blacklist: {
      // The user is allowed to disable the blacklist entirely by setting the threshold to 0.
      // Do not populate attacker-controlled state at all when disabled.
      final int limit = Sonar.get0().getConfig().getVerification().getBlacklistThreshold();
      if (limit <= 0) break blacklist;

      final String hostAddress = user.getInetAddress().getHostAddress();
      // Caffeine exposes a ConcurrentMap. compute() is atomic per key. Clamp at the configured
      // threshold and remember whether this invocation is the one that crossed it, so concurrent
      // failures cannot lose increments or publish duplicate blacklist-transition events.
      final java.util.concurrent.atomic.AtomicBoolean crossedThreshold =
        new java.util.concurrent.atomic.AtomicBoolean(false);
      Sonar.get0().getAntiBot().getBlacklist().asMap().compute(hostAddress, (key, oldScore) -> {
        final int previous = oldScore == null ? 0 : oldScore;
        if (previous >= limit) return previous;
        final int next = previous + 1;
        if (next >= limit) crossedThreshold.set(true);
        return next;
      });

      if (!crossedThreshold.get()) break blacklist;

      GlobalSonarStatistics.totalBlacklistedPlayers.incrementAndGet();

      // Call the BotBlacklistedEvent for external API usage
      Sonar.get0().getEventManager().publish(new UserBlacklistedEvent(user));

      XdpBlacklistSync.add(hostAddress);

      if (shouldLog) {
        Sonar.get0().getLogger().info(
          Sonar.get0().getConfig().getMessagesConfig().getString("verification.logs.blacklisted")
            .replace("<username>", user.getUsername())
            .replace("<ip>", Sonar.get0().getConfig().formatAddress(user.getInetAddress()))
            .replace("<protocol>", user.getProtocolVersion().getName()));
      }
    }

    // Throw an exception to avoid further code execution
    throw QuietDecoderException.INSTANCE;
  }

  protected final void checkState(final boolean state, final String failReason) {
    // Fails the verification if the condition is not met
    if (!state) {
      fail(failReason);
    }
  }

  private static final String[] TAB_COMPLETE_INJECTION_PATTERNS = {"while(", "for(", "{", "}", "ln("};

  protected final void checkTabCompleteInjection(final @NotNull String query) {
    if (query == null || query.isEmpty()) return;
    final String lower = query.toLowerCase();
    for (final String pattern : TAB_COMPLETE_INJECTION_PATTERNS) {
      if (lower.contains(pattern)) {
        final String safeQuery = query.length() > 128 ? query.substring(0, 128) : query;
        fail("tabcomplete injection: " + safeQuery.replace('\r', ' ').replace('\n', ' '));
        return;
      }
    }
  }
}
