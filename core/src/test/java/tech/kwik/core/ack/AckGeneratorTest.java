/*
 * Copyright © 2019, 2020, 2021, 2022, 2023, 2024, 2025, 2026 Peter Doornbosch
 *
 * This file is part of Kwik, an implementation of the QUIC protocol in Java.
 *
 * Kwik is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your option)
 * any later version.
 *
 * Kwik is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public License for
 * more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
package tech.kwik.core.ack;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import tech.kwik.core.common.EncryptionLevel;
import tech.kwik.core.common.PnSpace;
import tech.kwik.core.frame.AckFrame;
import tech.kwik.core.frame.Range;
import tech.kwik.core.impl.MockPacket;
import tech.kwik.core.impl.Version;
import tech.kwik.core.packet.RetryPacket;
import tech.kwik.core.packet.VersionNegotiationPacket;
import tech.kwik.core.recovery.RecoveryStatusProvider;
import tech.kwik.core.recovery.RttProvider;
import tech.kwik.core.send.Sender;
import tech.kwik.core.test.TestClock;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class AckGeneratorTest {

    private TestClock clock;
    private AckGenerator ackGenerator;
    private Sender sender;
    private RttProvider rttProvider;

    @BeforeEach
    void initObjectUnderTest() {
        clock = new TestClock();
        sender = mock(Sender.class);
        rttProvider = mock(RttProvider.class);
        ackGenerator = new AckGenerator(clock, PnSpace.App, sender, rttProvider, mock(RecoveryStatusProvider.class), 2);
    }

    @Test
    void newGeneratorDoesNotGenerateAck() {
        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void receivingPacketLeadsToSingleAck() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        assertThat(ackGenerator.hasAckToSend()).isEqualTo(true);

        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        assertThat(ack.getLargestAcknowledged()).isEqualTo(0);
        assertThat(ack.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L);
    }

    @Test
    void receivingMultipleConsequetivePacketLeadsToRangeAck() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(2, 83, EncryptionLevel.Initial));

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(true);

        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        assertThat(ack.getLargestAcknowledged()).isEqualTo(2);
        assertThat(ack.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L, 2L);
    }

    @Test
    void afterReceivingMorePacketsOldAcksRemain() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));

        AckFrame ack1 = ackGenerator.generateAckForPacket(1).get();
        assertThat(ack1.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L);

        ackGenerator.packetReceived(new MockPacket(3, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(5, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(6, 83, EncryptionLevel.Initial));

        AckFrame ack2 = ackGenerator.generateAckForPacket(1).get();

        assertThat(ack2.getLargestAcknowledged()).isEqualTo(6);
        assertThat(ack2.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L, 3L, 5L, 6L);
    }

    @Test
    void afterProcessingReceivedAckForAllSentAcksThereAreNoAcksToSend() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));

        AckFrame ack1 = ackGenerator.generateAckForPacket(1).get();
        assertThat(ack1.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L);

        ackGenerator.process(new AckFrame(1));

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void afterProcessingReceivedAckAcknowledgedAcksAreRemoved() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));

        AckFrame ack1 = ackGenerator.generateAckForPacket(6).get();
        assertThat(ack1.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L);

        ackGenerator.process(new AckFrame(6));  // This acks the ack sent in packet 6 -> ack1
        ackGenerator.packetReceived(new MockPacket(2, 83, EncryptionLevel.Initial));

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(true);

        AckFrame ack2 = ackGenerator.generateAckForPacket(2).get();
        assertThat(ack2.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(2L);
    }

    @Test
    @Timeout(value = 1, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void receivedAckWithEnormousRangeShouldBeProcessedEfficiently() {
        // Given
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));
        ackGenerator.generateAckForPacket(9);

        // When
        ackGenerator.process(new AckFrame(new Range(0L, (long) Integer.MAX_VALUE * 1000)));

        // Then
        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void receivingVersionNegotiationPacketDoesNotLeadToAck() {
        ackGenerator.packetReceived(new VersionNegotiationPacket());

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void receivingRetryPacketDoesNotLeadToAck() {
        ackGenerator.packetReceived(new RetryPacket(Version.getDefault()));

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void afterSendingAckThereIsNoNewAckToSend() throws Exception {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        assertThat(ackGenerator.hasNewAckToSend()).isEqualTo(true);

        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        assertThat(ackGenerator.hasNewAckToSend()).isEqualTo(false);
    }

    @Test
    void ifTheNotAcknowledgedPacketIsAckOnlyThereIsNowAckNewToSend() throws Exception {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial, new AckFrame()));
        assertThat(ackGenerator.hasNewAckToSend()).isEqualTo(false);
    }

    @Test
    void ifAckIsDelayedTheDelayFieldIsSet() throws Exception {
        // Given
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));

        // When
        clock.fastForward(10);

        // Then
        AckFrame ackFrame = ackGenerator.generateAckForPacket(13).get();
        assertThat(ackFrame.getAckDelay()).isGreaterThanOrEqualTo(10);
    }

    @Test
    void ifAckIsDelayedThenDelayFieldIsOnlySetForFirstAck() throws Exception {
        // Given
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));

        // When
        clock.fastForward(10);

        // Then
        AckFrame firstAckFrame = ackGenerator.generateAckForPacket(13).get();
        AckFrame secondAckFrame = ackGenerator.generateAckForPacket(14).get();
        assertThat(secondAckFrame.getAckDelay()).isEqualTo(0);
    }

    @Test
    void ifAcksAreDelayedThenAckDelayShouldBeBasedOnOldestAck() throws Exception {
        // Given
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));

        // When
        clock.fastForward(10);
        ackGenerator.packetReceived(new MockPacket(2, 83, EncryptionLevel.Initial));
        clock.fastForward(10);

        // Then
        Optional<AckFrame> ack = ackGenerator.generateAckForPacket(13);
        assertThat(ack.get().getAckDelay())
                .isGreaterThanOrEqualTo(20)
                .isLessThanOrEqualTo(25);
    }

    @Test
    void oneRttAcksAreGeneratedForEverySecondPacket() {
        // Given
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.App));

        // Then
        verify(sender, times(1)).sendAck(PnSpace.App, 20);
        clearInvocations(sender);

        // And When
        ackGenerator.packetReceived(new MockPacket(2, 83, EncryptionLevel.App));
        // Then
        verify(sender, timeout(1)).sendAck(PnSpace.App, 0);
    }

    @Test
    void removeOneExactlyMatchingAcknowlegdedRange() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        AckFrame ackFrame = new AckFrame(range(7, 10));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame);

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(1, 4));
    }

    @Test
    void removeMultipleExactlyMatchingAcknowlegdedRanges() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(27, 36), range(25, 25), range(15, 19), range(7, 10), range(1, 4)));
        AckFrame ackFrame = new AckFrame(List.of(range(25, 25), range(15, 19)));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame);

        // Then
        assertThat(ackedRanges).containsExactly(range(27, 36), range(7, 10), range(1, 4));
    }

    @Test
    void doNotRemoteNotMatchingAcknowlegdedRange() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(25, 29), range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(List.of(range(21, 23), range(15, 19)));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame);

        // Then
        assertThat(ackedRanges).containsExactly(range(25, 29), range(7, 10), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange1() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(7, 11));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame);

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange2() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(7, 9));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame);

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(10), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange3() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(6, 9));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame);

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(10), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange4() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(5, 10));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame);

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange5() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(2, 6));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame);

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(7, 10), range(1));
    }

    //region wants ack from peer
    @Test
    void shouldWantAckWhenTimeSinceLastCleanupWasLongEnoughInThePast() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        clock.fastForward(100);

        // When
        ackGenerator.process(new AckFrame(1));
        clock.fastForward(21);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isTrue();
    }

    @Test
    void whenTimeSinceLastCleanupSmallerThenRtt() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        clock.fastForward(100);

        // When
        ackGenerator.process(new AckFrame(1));
        clock.fastForward(19);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isFalse();
    }

    @Test
    void whenTimeSinceLastCleanupGreaterThenTinyRttButLessThenMinDuration() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(3);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        clock.fastForward(100);

        // When
        ackGenerator.process(new AckFrame(1));
        clock.fastForward(9);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isFalse();
    }

    @Test
    void shouldWantAckWhenLastAckElicitingSentOlderThanThreshold() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);

        ackGenerator.process(new AckFrame(1));

        // When
        clock.fastForward(31);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isTrue();
    }

    @Test
    void wantsAckReturnsFalseWhenLastAckElicitingSentTooRecent() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);

        ackGenerator.process(new AckFrame(1));

        clock.fastForward(30);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isFalse();
    }

    @Test
    void wantsAckReturnsFalseWhenStateIsNotLargeEnough() {
        // Given: only one received packet and one ack sent — state below threshold after cleanup
        ackGenerator.packetReceived(new MockPacket(5, 83, EncryptionLevel.App));
        ackGenerator.generateAckForPacket(1);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        ackGenerator.process(new AckFrame(1));
        clock.fastForward(31);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isFalse();
    }

    @Test
    void wantsAckReturnsTrueWhenAckSentLogIsLargeEvenWithOnlyOneRange() {
        // Given: one range in rangesToAcknowledge (not large), but three entries in the ack-sent log (large)
        setupLargeAckState(LargeAckState.ACK_SENT_LOG);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        ackGenerator.process(new AckFrame(1));

        // When
        clock.fastForward(31);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isTrue();
    }
    //endregion

    //region helpers
    enum LargeAckState { RANGES, ACK_SENT_LOG }

    private void setupLargeAckState(LargeAckState type) {
        ackGenerator.packetReceived(new MockPacket(5, 83, EncryptionLevel.App));
        ackGenerator.generateAckForPacket(1);
        if (type == LargeAckState.RANGES) {
            // Non-contiguous packets form separate ranges that remain in rangesToAcknowledge after cleanup,
            // exceeding the largeMaintainedState threshold.
            ackGenerator.packetReceived(new MockPacket(10, 83, EncryptionLevel.App));
            ackGenerator.packetReceived(new MockPacket(20, 83, EncryptionLevel.App));
            ackGenerator.packetReceived(new MockPacket(30, 83, EncryptionLevel.App));
        }
        else {
            // Sending acks for multiple unconfirmed packet numbers fills ackSentWithPacket; after process()
            // clears the first entry, enough remain to exceed the largeMaintainedState threshold.
            ackGenerator.generateAckForPacket(2);
            ackGenerator.generateAckForPacket(3);
            ackGenerator.generateAckForPacket(4);
        }
    }

    private Range range(int from, int to) {
        return new Range(from, to);
    }

    private Range range(int single) {
        return new Range(single, single);
    }
    //endregion
}