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

package xyz.jonesdev.sonar.common.cloud;

import lombok.experimental.UtilityClass;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import xyz.jonesdev.sonar.api.Sonar;

import java.io.BufferedReader;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@UtilityClass
public class XcordCloudDownloader {
  private static final int MAX_BLACKLIST_ENTRIES = 1_000_000;
  private static final int MAX_IP_TEXT_LENGTH = 64;
  private static final long MAX_RESPONSE_BYTES = 64L * 1024L * 1024L;
  private static final String LICENSE_ENDPOINT = "/license";
  private static final String IP_BLACKLIST_ENDPOINT = "/blacklistv2.txt";
  private static final String DOS_BLACKLIST_ENDPOINT = "/dosblacklist.txt";

  private static volatile boolean licenseValid = false;

  public static boolean verifyLicense(final @NotNull String apiUrl, final @NotNull String licenseKey) {
    HttpURLConnection connection = null;
    try {
      final URL url = secureUrl(apiUrl, LICENSE_ENDPOINT);
      connection = (HttpURLConnection) url.openConnection();
      connection.setInstanceFollowRedirects(false);
      connection.setRequestMethod("GET");
      connection.setRequestProperty("license-key", licenseKey);
      connection.setConnectTimeout(10000);
      connection.setReadTimeout(10000);

      final int responseCode = connection.getResponseCode();
      if (responseCode == 200) {
        licenseValid = true;
        Sonar.get0().getLogger().info("XCord license verified successfully.");
        return true;
      } else {
        licenseValid = false;
        Sonar.get0().getLogger().warn("XCord license verification failed: HTTP {}", responseCode);
        return false;
      }
    } catch (Exception exception) {
      licenseValid = false;
      Sonar.get0().getLogger().error("Error verifying XCord license: {}", exception.getMessage());
      return false;
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
    }
  }

  @Nullable private static Set<String> downloadBlacklist(final @NotNull String apiUrl,
                                                final @NotNull String licenseKey,
                                                final @NotNull String endpoint) {
    HttpURLConnection connection = null;
    try {
      final URL url = secureUrl(apiUrl, endpoint);
      connection = (HttpURLConnection) url.openConnection();
      connection.setInstanceFollowRedirects(false);
      connection.setRequestMethod("GET");
      connection.setRequestProperty("license-key", licenseKey);
      connection.setConnectTimeout(15000);
      connection.setReadTimeout(15000);

      final int responseCode = connection.getResponseCode();
      if (responseCode != 200) {
        Sonar.get0().getLogger().warn("Failed to download XCord blacklist ({}): HTTP {}", endpoint, responseCode);
        return null;
      }

      final long contentLength = connection.getContentLengthLong();
      if (contentLength > MAX_RESPONSE_BYTES) {
        Sonar.get0().getLogger().warn("XCord blacklist response is too large: {} bytes", contentLength);
        return null;
      }

      final Set<String> result = ConcurrentHashMap.newKeySet();
      try (final InputStream limited = new LimitedInputStream(connection.getInputStream(), MAX_RESPONSE_BYTES);
           final BufferedReader reader = new BufferedReader(
             new InputStreamReader(limited, StandardCharsets.UTF_8))) {
        String line;
        while ((line = reader.readLine()) != null) {
          line = line.trim();
          if (line.isEmpty() || line.startsWith("#") || line.length() > MAX_IP_TEXT_LENGTH) {
            continue;
          }
          if (isLiteralIp(line)) {
            result.add(line);
            if (result.size() >= MAX_BLACKLIST_ENTRIES) {
              Sonar.get0().getLogger().warn("XCord blacklist reached the safety limit of {} entries.", MAX_BLACKLIST_ENTRIES);
              break;
            }
          }
        }
      }

      Sonar.get0().getLogger().info("Downloaded {} entries from XCord {}", result.size(), endpoint);
      return result;
    } catch (Exception exception) {
      Sonar.get0().getLogger().error("Error downloading XCord blacklist ({}): {}", endpoint, exception.getMessage());
      return null;
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
    }
  }

  public static void refreshAll() {
    final String apiUrl = Sonar.get0().getConfig().getGeneralConfig().getString("xcord-cloud.api-url");
    final String licenseKey = Sonar.get0().getConfig().getGeneralConfig().getString("xcord-cloud.license-key");

    if (!licenseValid) {
      if (!verifyLicense(apiUrl, licenseKey)) {
        return;
      }
    }

    final Set<String> newIpBlacklist = downloadBlacklist(apiUrl, licenseKey, IP_BLACKLIST_ENDPOINT);
    final Set<String> newDosBlacklist = downloadBlacklist(apiUrl, licenseKey, DOS_BLACKLIST_ENDPOINT);

    if (newIpBlacklist == null || newDosBlacklist == null) {
      Sonar.get0().getLogger().warn("XCord cloud blacklist download partially failed, keeping existing blacklist.");
      return;
    }

    final Set<String> combined = ConcurrentHashMap.newKeySet();
    for (final String ip : newIpBlacklist) {
      if (combined.size() >= MAX_BLACKLIST_ENTRIES) break;
      combined.add(ip);
    }
    for (final String ip : newDosBlacklist) {
      if (combined.size() >= MAX_BLACKLIST_ENTRIES) break;
      combined.add(ip);
    }
    Sonar.get0().getAntiBot().setXcordBlacklist(combined);

    Sonar.get0().getLogger().info("XCord cloud blacklist refreshed: {} IP entries, {} DoS entries",
      newIpBlacklist.size(), newDosBlacklist.size());
  }

  private static @NotNull URL secureUrl(final @NotNull String apiUrl, final @NotNull String endpoint) throws Exception {
    if (apiUrl.isBlank()) {
      throw new IllegalArgumentException("XCord cloud API URL is empty");
    }
    final URL url = new URL(apiUrl + endpoint);
    if (!"https".equalsIgnoreCase(url.getProtocol()) || url.getHost().isEmpty() || url.getUserInfo() != null) {
      throw new IllegalArgumentException("XCord cloud requires a plain HTTPS origin without user-info");
    }
    return url;
  }

  private static boolean isLiteralIp(final @NotNull String value) {
    if (value.indexOf(':') >= 0) {
      // IPv6: permit only characters that can occur in an address literal, then parse without DNS.
      for (int i = 0; i < value.length(); i++) {
        final char c = value.charAt(i);
        final boolean allowed = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
          || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
        if (!allowed) return false;
      }
      try {
        return InetAddress.getByName(value) instanceof Inet6Address;
      } catch (Exception ignored) {
        return false;
      }
    }

    final String[] parts = value.split("\\.", -1);
    if (parts.length != 4) return false;
    for (final String part : parts) {
      if (part.isEmpty() || part.length() > 3) return false;
      int octet = 0;
      for (int i = 0; i < part.length(); i++) {
        final char c = part.charAt(i);
        if (c < '0' || c > '9') return false;
        octet = octet * 10 + (c - '0');
      }
      if (octet > 255) return false;
    }
    return true;
  }

  private static final class LimitedInputStream extends FilterInputStream {
    private long remaining;

    private LimitedInputStream(final InputStream in, final long limit) {
      super(in);
      this.remaining = limit;
    }

    @Override
    public int read() throws IOException {
      if (remaining <= 0) throw new IOException("XCord response exceeded safety limit");
      final int value = super.read();
      if (value >= 0) remaining--;
      return value;
    }

    @Override
    public int read(final byte[] bytes, final int offset, final int length) throws IOException {
      if (remaining <= 0) throw new IOException("XCord response exceeded safety limit");
      final int allowed = (int) Math.min(length, remaining);
      final int read = super.read(bytes, offset, allowed);
      if (read > 0) remaining -= read;
      return read;
    }
  }

  public static boolean isLicenseValid() {
    return licenseValid;
  }
}
