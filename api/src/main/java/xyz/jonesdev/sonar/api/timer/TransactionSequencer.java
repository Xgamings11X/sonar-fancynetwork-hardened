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

package xyz.jonesdev.sonar.api.timer;

import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;

public final class TransactionSequencer {
  private final AtomicInteger sequenceCounter = new AtomicInteger(ThreadLocalRandom.current().nextInt(0x8000));
  private final ConcurrentLinkedQueue<PendingEntry> pending = new ConcurrentLinkedQueue<>();
  private volatile long playerClockAtLeast = System.nanoTime();
  private volatile long transactionPingNanos = 0;

  public short nextId() {
    return (short) -((sequenceCounter.incrementAndGet() & 0x7FFF));
  }

  public void recordSend(final short id) {
    pending.add(new PendingEntry(id, System.nanoTime()));
  }

  public int confirmResponse(final short id) {
    int skipped = 0;
    boolean found = false;
    for (final PendingEntry entry : pending) {
      if (entry.id == id) {
        found = true;
        break;
      }
      skipped++;
    }
    if (!found) {
      return -1;
    }
    PendingEntry data;
    do {
      data = pending.poll();
      if (data == null) {
        break;
      }
      playerClockAtLeast = data.nanoTime;
      transactionPingNanos = System.nanoTime() - data.nanoTime;
    } while (data.id != id);
    return skipped;
  }

  public long getPlayerClockAtLeast() {
    return playerClockAtLeast;
  }

  public long getTransactionPing() {
    return transactionPingNanos;
  }

  private static final class PendingEntry {
    final short id;
    final long nanoTime;

    PendingEntry(final short id, final long nanoTime) {
      this.id = id;
      this.nanoTime = nanoTime;
    }
  }
}
