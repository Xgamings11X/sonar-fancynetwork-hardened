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

package xyz.jonesdev.sonar.common.protocol.cache;

import java.util.HashMap;
import java.util.Map;

public final class VersionCompatMap {
  private static final Map<Integer, Integer> COMPAT_MAP = new HashMap<>();

  static {
    COMPAT_MAP.put(772, 771);
    COMPAT_MAP.put(773, 771);
    COMPAT_MAP.put(774, 771);
  }

  public static int resolve(final int protocolId) {
    final Integer mapped = COMPAT_MAP.get(protocolId);
    return mapped != null ? mapped : protocolId;
  }

  private VersionCompatMap() {
  }
}
