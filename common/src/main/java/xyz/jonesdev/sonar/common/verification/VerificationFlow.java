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

import org.jetbrains.annotations.NotNull;
import xyz.jonesdev.sonar.api.Sonar;
import xyz.jonesdev.sonar.api.antibot.AntiBot;
import xyz.jonesdev.sonar.api.antibot.SonarUser;

import java.util.concurrent.ThreadLocalRandom;

public final class VerificationFlow {

  public enum Stage {
    PROTOCOL,
    VEHICLE,
    CAPTCHA,
    FINISH
  }

  public static @NotNull Stage nextAfterGravity(final @NotNull SonarUser user) {
    if (ThreadLocalRandom.current().nextBoolean()) {
      return Stage.PROTOCOL;
    }
    if (canDoVehicle(user)) {
      return Stage.VEHICLE;
    }
    return Stage.PROTOCOL;
  }

  public static @NotNull Stage nextAfterProtocol(final @NotNull SonarUser user,
                                                  final boolean didVehicle) {
    if (!didVehicle && canDoVehicle(user)) {
      return Stage.VEHICLE;
    }
    return nextTerminal(user);
  }

  public static @NotNull Stage nextAfterVehicle(final @NotNull SonarUser user,
                                                 final boolean didProtocol) {
    if (!didProtocol) {
      return Stage.PROTOCOL;
    }
    return nextTerminal(user);
  }

  public static @NotNull Stage nextTerminal(final @NotNull SonarUser user) {
    if (user.isForceCaptcha() || Sonar.get0().getAntiBot().shouldPerformCaptcha()) {
      return Stage.CAPTCHA;
    }
    return Stage.FINISH;
  }

  private static boolean canDoVehicle(final @NotNull SonarUser user) {
    return !user.isGeyser()
      && AntiBot.shouldPerform(Sonar.get0().getConfig().getVerification().getVehicle().getTiming());
  }

  private VerificationFlow() {}
}
