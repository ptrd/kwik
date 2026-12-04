/*
 * Copyright © 2021, 2022, 2023, 2024, 2025, 2026 Peter Doornbosch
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
package tech.kwik.core.server.impl;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.mockito.invocation.InvocationOnMock;
import org.mockito.stubbing.Answer;
import tech.kwik.agent15.ProtectionKeysType;
import tech.kwik.agent15.TlsConstants;
import tech.kwik.agent15.TlsProtocolException;
import tech.kwik.agent15.alert.HandshakeFailureAlert;
import tech.kwik.agent15.engine.ServerMessageSender;
import tech.kwik.agent15.engine.TlsServerEngine;
import tech.kwik.agent15.engine.TlsServerEngineFactory;
import tech.kwik.agent15.engine.TlsStatusEventHandler;
import tech.kwik.agent15.engine.impl.TlsServerEngineImpl;
import tech.kwik.agent15.extension.ApplicationLayerProtocolNegotiationExtension;
import tech.kwik.agent15.extension.Extension;
import tech.kwik.agent15.extension.KeyShareExtension;
import tech.kwik.agent15.handshake.ClientHello;
import tech.kwik.core.ConnectionListener;
import tech.kwik.core.ConnectionTerminatedEvent;
import tech.kwik.core.QuicConnection;
import tech.kwik.core.common.EncryptionLevel;
import tech.kwik.core.crypto.ConnectionSecrets;
import tech.kwik.core.crypto.CryptoStream;
import tech.kwik.core.frame.*;
import tech.kwik.core.impl.*;
import tech.kwik.core.log.Logger;
import tech.kwik.core.packet.HandshakePacket;
import tech.kwik.core.packet.InitialPacket;
import tech.kwik.core.packet.PacketMetaData;
import tech.kwik.core.packet.QuicPacket;
import tech.kwik.core.send.SendStatistics;
import tech.kwik.core.send.SenderImpl;
import tech.kwik.core.server.ApplicationProtocolConnection;
import tech.kwik.core.server.ApplicationProtocolConnectionFactory;
import tech.kwik.core.server.ServerConnectionConfig;
import tech.kwik.core.server.ServerConnectionRegistry;
import tech.kwik.core.socket.ServerConnectionSocketManager;
import tech.kwik.core.stream.StreamManager;
import tech.kwik.core.test.FieldReader;
import tech.kwik.core.test.FieldSetter;
import tech.kwik.core.tls.QuicTransportParametersExtension;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static tech.kwik.core.QuicConstants.TransportParameterId.*;
import static tech.kwik.core.test.ByteUtils.hexToBytes;


class ServerConnectionImplTest {

    public static final byte[] KEY_EXCHANGE_DATA = hexToBytes("045d58e52e3deee2e8b78ec51e2d0cedb5080c8244bd3f651219cc48f3d3d404399d6748ab3eaaca0e32b927fc5e8107628e636b614cab332d8637c1d61caccdda");

    public static final String DEFAULT_APPLICATION_PROTOCOL = "hq-29";
    private ServerConnectionImpl connection;
    private ApplicationLayerProtocolNegotiationExtension alpn = new ApplicationLayerProtocolNegotiationExtension(DEFAULT_APPLICATION_PROTOCOL);
    private TlsServerEngine tlsServerEngine;
    private TlsServerEngineFactory tlsServerEngineFactory;
    private ServerConnectionSocketManager socketManager;

    //region setup
    @BeforeEach
    void setupObjectUnderTest() throws Exception {
        tlsServerEngineFactory = createTlsServerEngine();
        connection = createServerConnection(tlsServerEngineFactory, new byte[8]);
    }
    //endregion

    //region tls error in handshake
    @Test
    void whenParsingClientHelloLeadsToTlsErrorConnectionIsClosed() throws Exception {
        // When
        connection.process(new InitialPacket(Version.getDefault(), new byte[8], new byte[8], null, new CryptoFrame(Version.getDefault(), new byte[123])), mock(PacketMetaData.class));

        // Then
        verify(connection.getSender()).send(argThat(frame -> frame instanceof ConnectionCloseFrame), eq(EncryptionLevel.Initial));
    }

    @Test
    void engineNotBeingAbleToNegotiateCipherShouldCloseConnection() throws Exception {
        // Given
        ((MockTlsServerEngine) tlsServerEngine).injectErrorInReceivingClientHello(() -> new HandshakeFailureAlert(""));

        // When
        ClientHello ch = createDefaultClientHello(TlsConstants.CipherSuite.TLS_CHACHA20_POLY1305_SHA256);
        CryptoFrame cryptoFrame = new CryptoFrame(Version.getDefault(), ch.getBytes());
        connection.process(new InitialPacket(Version.getDefault(), new byte[8], new byte[8], null, cryptoFrame), mock(PacketMetaData.class));

        // Then
        verify(connection.getSender()).send(argThat(frame -> frame instanceof ConnectionCloseFrame), eq(EncryptionLevel.Initial));
    }

    @Test
    void failingAlpnNegotiationLeadsToCloseConnection() throws Exception {
        // When
        List<Extension> clientExtensions = List.of(new ApplicationLayerProtocolNegotiationExtension("h2"), createTransportParametersExtension());
        ClientHello ch = createDefaultClientHello(clientExtensions);
        CryptoFrame cryptoFrame = new CryptoFrame(Version.getDefault(), ch.getBytes());
        connection.process(new InitialPacket(Version.getDefault(), new byte[8], new byte[8], null, cryptoFrame), mock(PacketMetaData.class));

        // Then
        verify(connection.getSender()).send(argThat(frame -> frame instanceof ConnectionCloseFrame
                && ((ConnectionCloseFrame) frame).getErrorCode() == 0x100 + TlsConstants.AlertDescription.no_application_protocol.value),
                eq(EncryptionLevel.Initial));
    }
    //endregion

    //region transport parameters
    @Test
    void clientHelloLackingTransportParametersExtensionLeadsToConnectionClose() throws Exception {
        // When
        List<Extension> clientExtensions = List.of(alpn);
        connection.process(createInitialClientPacket(clientExtensions), mock(PacketMetaData.class));

        // Then
        verify(connection.getSender()).send(argThat(frame -> frame instanceof ConnectionCloseFrame
                && ((ConnectionCloseFrame) frame).getErrorCode() == 0x100 + TlsConstants.AlertDescription.missing_extension.value),
                eq(EncryptionLevel.Initial));
    }

    @Test
    void clientHelloWithCorrectTransportParametersIsAccepted() throws Exception {
        // When
        TransportParameters clientTransportParams = createDefaultTransportParameters();
        connection.process(createInitialClientPacket(clientTransportParams), mock(PacketMetaData.class));

        // Then
        List<Extension> serverExtensions = tlsServerEngine.getServerExtensions();
        assertThat(serverExtensions).hasAtLeastOneElementOfType(QuicTransportParametersExtension.class);
    }

    @ParameterizedTest
    @MethodSource("provideTransportParametersWithInvalidValue")
    void whenTransportParametersContainsInvalidValueServerShouldCloseConnection(TransportParameters tp) throws Exception {
        // When
        QuicTransportParametersExtension transportParametersExtension = new QuicTransportParametersExtension(Version.getDefault(), tp, Role.Client);
        connection.process(createInitialClientPacket(transportParametersExtension), mock(PacketMetaData.class));

        // Then
        verify(connection.getSender()).send(argThat(frame -> frame instanceof ConnectionCloseFrame
                && ((ConnectionCloseFrame) frame).getErrorCode() == 0x08),
                eq(EncryptionLevel.Initial));
    }

    @ParameterizedTest
    @MethodSource("provideInvalidTransportParametersForClient")
    void whenTransportParametersContainsInvalidParameterServerShouldCloseConnection(TransportParameters tp) throws Exception {
        // When
        QuicTransportParametersExtension transportParametersExtension = new QuicTransportParametersExtensionTest(tp);
        connection.process(createInitialClientPacket(transportParametersExtension), mock(PacketMetaData.class));

        // Then
        verify(connection.getSender()).send(argThat(frame -> frame instanceof ConnectionCloseFrame
                && ((ConnectionCloseFrame) frame).getErrorCode() == 0x08),
                eq(EncryptionLevel.Initial));
    }

    @Test
    void whenTransportParametersAreProcessedStreamManagerDefaultsShouldHaveBeenSet() throws Exception {
        // Given
        StreamManager streamManager = mock(StreamManager.class);
        FieldSetter.setField(connection, connection.getClass().getDeclaredField("streamManager"), streamManager);

        TransportParameters clientTransportParams = createDefaultTransportParameters();
        clientTransportParams.setInitialMaxStreamsUni(3);
        clientTransportParams.setInitialMaxStreamsBidi(100);

        // When
        connection.process(createInitialClientPacket(clientTransportParams), mock(PacketMetaData.class));

        // Then
        verify(streamManager).setInitialMaxStreamsUni(longThat(value -> value == 3));
        verify(streamManager).setInitialMaxStreamsBidi(longThat(value -> value == 100));
    }

    @Test
    void serverShouldSendAlpnAndQuicTransportParameterExtensions() throws Exception {
        // When
        connection.process(createInitialClientPacket(createDefaultTransportParameters()), mock(PacketMetaData.class));

        // Then
        TlsServerEngine tlsEngine = (TlsServerEngine) new FieldReader(connection, connection.getClass().getDeclaredField("tlsEngine")).read();
        assertThat(tlsEngine.getServerExtensions()).hasAtLeastOneElementOfType(ApplicationLayerProtocolNegotiationExtension.class);
        assertThat(tlsEngine.getServerExtensions()).hasAtLeastOneElementOfType(QuicTransportParametersExtension.class);
    }

    @Test
    void serverShouldSendTransportParameterDisableActiveMigration() throws Exception {
        // When
        connection.process(createInitialClientPacket(createDefaultTransportParameters()), mock(PacketMetaData.class));

        // Then
        TlsServerEngine tlsEngine = (TlsServerEngine) new FieldReader(connection, connection.getClass().getDeclaredField("tlsEngine")).read();
        assertThat(tlsEngine.getServerExtensions()).hasAtLeastOneElementOfType(QuicTransportParametersExtension.class);
        QuicTransportParametersExtension tpExtension = (QuicTransportParametersExtension) tlsEngine.getServerExtensions().stream().filter(ext -> ext instanceof QuicTransportParametersExtension).findFirst().get();
        assertThat(tpExtension.getTransportParameters().getDisableMigration()).isTrue();
    }

    @Test
    void whenDatagramExtensionIsEnabledTransportParameterShouldBeSent() throws Exception {
        // Given
        connection.enableDatagramExtension();

        // When
        connection.process(createInitialClientPacket(createDefaultTransportParameters()), mock(PacketMetaData.class));

        // Then
        TlsServerEngine tlsEngine = (TlsServerEngine) new FieldReader(connection, connection.getClass().getDeclaredField("tlsEngine")).read();
        QuicTransportParametersExtension tpExtension = (QuicTransportParametersExtension) tlsEngine.getServerExtensions().stream().filter(ext -> ext instanceof QuicTransportParametersExtension).findFirst().get();
        assertThat(tpExtension.getTransportParameters().getMaxDatagramFrameSize()).isGreaterThan(0);
    }

    @Test
    void whenDatagramExtensionIsEnabledAndClientHasEnabledItTooTransportParameterShouldBeSent() throws Exception {
        // Given
        connection.enableDatagramExtension();
        TransportParameters clientTransportParameters = createDefaultTransportParameters();
        clientTransportParameters.setMaxDatagramFrameSize(1234);

        // When
        connection.process(createInitialClientPacket(clientTransportParameters), mock(PacketMetaData.class));

        // Then
        TlsServerEngine tlsEngine = (TlsServerEngine) new FieldReader(connection, connection.getClass().getDeclaredField("tlsEngine")).read();
        QuicTransportParametersExtension tpExtension = (QuicTransportParametersExtension) tlsEngine.getServerExtensions().stream().filter(ext -> ext instanceof QuicTransportParametersExtension).findFirst().get();
        assertThat(tpExtension.getTransportParameters().getMaxDatagramFrameSize()).isGreaterThan(0);
    }
    //endregion

    //region reliable stream reset
    @Test
    void whenReliableStreamResetIsEnabledTransportParameterShouldBeSent() throws Exception {
        // Given
        connection.enableReliableStreamReset();

        // When
        connection.process(createInitialClientPacket(createDefaultTransportParameters()), mock(PacketMetaData.class));

        // Then
        TlsServerEngine tlsEngine = (TlsServerEngine) new FieldReader(connection, connection.getClass().getDeclaredField("tlsEngine")).read();
        QuicTransportParametersExtension tpExtension = (QuicTransportParametersExtension) tlsEngine.getServerExtensions().stream().filter(ext -> ext instanceof QuicTransportParametersExtension).findFirst().get();
        assertThat(tpExtension.getTransportParameters().isResetStreamAtSupported()).isTrue();
    }

    @Test
    void whenReliableStreamResetIsNotEnabledTransportParameterShouldNotBeSent() throws Exception {
        // When
        connection.process(createInitialClientPacket(createDefaultTransportParameters()), mock(PacketMetaData.class));

        // Then
        TlsServerEngine tlsEngine = (TlsServerEngine) new FieldReader(connection, connection.getClass().getDeclaredField("tlsEngine")).read();
        QuicTransportParametersExtension tpExtension = (QuicTransportParametersExtension) tlsEngine.getServerExtensions().stream().filter(ext -> ext instanceof QuicTransportParametersExtension).findFirst().get();
        assertThat(tpExtension.getTransportParameters().isResetStreamAtSupported()).isFalse();
    }
    //endregion

    //region compatible version negotiation
    @Test
    void versionInformationWithSupportedOtherVersionLeadsToVersionChange() throws Exception {
        var connectionSecrets = spyOnConnectionSecrets();

        // Given
        TransportParameters.VersionInformation versionInfo = new TransportParameters.VersionInformation(Version.QUIC_version_1, List.of(Version.QUIC_version_2, Version.QUIC_version_1));
        List<Extension> clientExtensions = List.of(alpn, createTransportParametersExtension(versionInfo));
        ClientHello ch = createDefaultClientHello(clientExtensions);
        CryptoFrame cryptoFrame = new CryptoFrame(Version.QUIC_version_1, ch.getBytes());

        // When
        connection.process(new InitialPacket(Version.QUIC_version_1, new byte[8], new byte[8], null, cryptoFrame), mock(PacketMetaData.class));

        // Then
        assertThat(connection.getQuicVersion()).isEqualTo(QuicConnection.QuicVersion.V2);
        verify(connectionSecrets).recomputeInitialKeys();
    }

    @Test
    void versionInformationWithoutSupportedOtherVersionLeadsToNoVersionChange() throws Exception {
        var connectionSecrets = spyOnConnectionSecrets();

        // Given
        TransportParameters.VersionInformation versionInfo = new TransportParameters.VersionInformation(Version.QUIC_version_1, List.of(Version.parse(0x1a2a3a4a), Version.QUIC_version_1));
        List<Extension> clientExtensions = List.of(alpn, createTransportParametersExtension(versionInfo));
        ClientHello ch = createDefaultClientHello(clientExtensions);
        CryptoFrame cryptoFrame = new CryptoFrame(Version.QUIC_version_1, ch.getBytes());

        // When
        connection.process(new InitialPacket(Version.QUIC_version_1, new byte[8], new byte[8], null, cryptoFrame), mock(PacketMetaData.class));

        // Then
        assertThat(connection.getQuicVersion()).isEqualTo(QuicConnection.QuicVersion.V1);
        verify(connectionSecrets, never()).recomputeInitialKeys();
    }
    //endregion

    //region handshake status
    @Test
    void afterProcessingFirstInitialPacketConnectionStatusShouldBeHandshaking() throws Exception {
        // Given
        FieldReader fieldReader = new FieldReader(connection, QuicConnectionImpl.class.getDeclaredField("connectionState"));

        // When
        connection.process(createInitialClientPacket(createDefaultTransportParameters()), mock(PacketMetaData.class));

        // Then
        assertThat(fieldReader.read()).isEqualTo(QuicConnectionImpl.Status.Handshaking);
    }

    @Test
    void whenHandshakeIsFinishedConnectionStatusShouldBeConnected() throws Exception {
        // Given
        FieldReader fieldReader = new FieldReader(connection, QuicConnectionImpl.class.getDeclaredField("connectionState"));
        simulateHandshakeSuccesfullyFinished();

        // When
        connection.handshakeFinished();

        // Then
        assertThat(fieldReader.read()).isEqualTo(QuicConnectionImpl.Status.Connected);
    }

    @Test
    void retransmittedOriginalInitialMessageIsProcessedToo() throws Exception {
        byte[] odcid = new byte[] { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };
        connection = createServerConnection(tlsServerEngineFactory, odcid);
        CryptoFrame firstFrame = mock(CryptoFrame.class);
        CryptoFrame secondFrame = mock(CryptoFrame.class);
        InitialPacket packet1 = new InitialPacket(Version.getDefault(), new byte[8], odcid, null, firstFrame);
        InitialPacket packet2 = new InitialPacket(Version.getDefault(), new byte[8], odcid, null, secondFrame);
        connection.process(packet1, metaDataForNow());
        connection.process(packet2, metaDataForNow());

        verify(firstFrame).accept(any(FrameProcessor.class), any(QuicPacket.class), any(PacketMetaData.class));
        verify(secondFrame).accept(any(FrameProcessor.class), any(QuicPacket.class), any(PacketMetaData.class));
    }
    //endregion

    //region destination connection id
    @Test
    void newServerConnectionUsesOriginalScidAsDcid() throws Exception {
        byte[] clientSourceCid = new byte[] { 0x03, 0x07, 0x05, 0x01 };
        byte[] odcid = new byte[] { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };

        // When
        connection = createServerConnection(tlsServerEngineFactory, null, clientSourceCid, odcid, cid -> {});

        // Then
        assertThat(connection.getConnectionIdManager().getPeerConnectionId(connection.getInitialRemoteAddress())).isEqualTo(clientSourceCid);
    }
    //endregion

    //region retry
    @Test
    void whenCreatedAfterRetryTransportParametersShouldContainRetrySourceConnectionId() throws Exception {
        // Given
        byte[] odcid = { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };
        byte[] retryScid = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        connection = createServerConnection(tlsServerEngineFactory, retryScid, new byte[8], odcid, cid -> {});
        QuicFrame clientHello = createInitialClientPacket(createDefaultTransportParameters()).getFrames().get(0);

        // When
        connection.process(new InitialPacket(Version.getDefault(), new byte[8], retryScid, null, clientHello), mock(PacketMetaData.class));

        // Then
        TlsServerEngine tlsEngine = (TlsServerEngine) new FieldReader(connection, connection.getClass().getDeclaredField("tlsEngine")).read();
        QuicTransportParametersExtension tpExtension = (QuicTransportParametersExtension) tlsEngine.getServerExtensions().stream().filter(ext -> ext instanceof QuicTransportParametersExtension).findFirst().get();
        assertThat(tpExtension.getTransportParameters().getRetrySourceConnectionId()).isEqualTo(retryScid);
        assertThat(tpExtension.getTransportParameters().getOriginalDestinationConnectionId()).isEqualTo(odcid);
    }

    @Test
    void whenCreatedWithoutRetryTransportParametersShouldNotContainRetrySourceConnectionId() throws Exception {
        // When
        connection.process(createInitialClientPacket(createDefaultTransportParameters()), mock(PacketMetaData.class));

        // Then
        TlsServerEngine tlsEngine = (TlsServerEngine) new FieldReader(connection, connection.getClass().getDeclaredField("tlsEngine")).read();
        QuicTransportParametersExtension tpExtension = (QuicTransportParametersExtension) tlsEngine.getServerExtensions().stream().filter(ext -> ext instanceof QuicTransportParametersExtension).findFirst().get();
        assertThat(tpExtension.getTransportParameters().getRetrySourceConnectionId()).isNull();
    }

    @Test
    void whenCreatedAfterRetryInitialPacketsWithRetrySourceConnectionIdShouldBeAccepted() throws Exception {
        // Given
        byte[] odcid = { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };
        byte[] retryScid = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        connection = createServerConnection(tlsServerEngineFactory, retryScid, new byte[8], odcid, cid -> {});

        // When
        boolean accepted = connection.checkDestinationConnectionId(new InitialPacket(Version.getDefault(), new byte[8], retryScid, null, new CryptoFrame()));

        // Then
        assertThat(accepted).isTrue();
        assertThat(connection.getOriginalDestinationConnectionId()).isEqualTo(odcid);
    }
    //endregion

    //region close callback
    @Test
    void whenServerConnectionIsAbortedCloseCallbackShouldBeCalled() throws Exception {
        // Given
        byte[] odcid = { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };
        AtomicBoolean closeCallbackIsCalled = new AtomicBoolean(false);
        connection = createServerConnection(createTlsServerEngine(), null, new byte[8], odcid, cid -> closeCallbackIsCalled.set(true));

        // When
        connection.abortConnection(new RuntimeException("injected error"));

        // Then
        SenderImpl sender = (SenderImpl) new FieldReader(connection, connection.getClass().getDeclaredField("sender")).read();
        ArgumentCaptor<Runnable> postShutdownAction = ArgumentCaptor.forClass(Runnable.class);
        verify(sender).shutdown(postShutdownAction.capture());
        when(sender.getStatistics()).thenReturn(mock(SendStatistics.class));
        postShutdownAction.getValue().run();  // Simulate sender thread executing post shutdown action
        assertThat(closeCallbackIsCalled.get()).isTrue();
    }

    @Test
    void whenServerConnectionIsAbortedItShouldBeTerminated() throws Exception {
        // Given
        connection = createServerConnection(createTlsServerEngine(), null, new byte[8], new byte[8], cid -> {});
        SenderImpl sender = (SenderImpl) new FieldReader(connection, connection.getClass().getDeclaredField("sender")).read();

        // When
        connection.abortConnection(new RuntimeException("injected error"));

        // Then
        verify(sender).stop();
        verify(sender).shutdown(any(Runnable.class));
        assertThat(connection.isClosed()).isTrue();
    }

    @Test
    void whenServerConnectionIsAbortedConnectionTerminatedEventShouldIndicateInternalError() throws Exception {
        // Given
        connection = createServerConnection(createTlsServerEngine(), null, new byte[8], new byte[8], cid -> {});
        List<ConnectionTerminatedEvent> events = new CopyOnWriteArrayList<>();
        connection.setConnectionListener(new ConnectionListener() {
            @Override
            public void disconnected(ConnectionTerminatedEvent event) {
                events.add(event);
            }
        });

        // When
        connection.abortConnection(new RuntimeException("injected error"));

        // Then
        Instant deadline = Instant.now().plusSeconds(2);
        while (events.isEmpty() && Instant.now().isBefore(deadline)) {
            Thread.sleep(10);
        }
        assertThat(events).hasSize(1);
        assertThat(events.get(0).closeReason()).isEqualTo(ConnectionTerminatedEvent.CloseReason.InternalError);
        assertThat(events.get(0).closedByPeer()).isFalse();
    }
    //endregion

    //region handshake timeout
    @Test
    void whenHandshakeDoesNotCompleteInTimeConnectionShouldBeDroppedSilently() throws Exception {
        // Given
        AtomicBoolean closeCallbackIsCalled = new AtomicBoolean(false);

        // When
        connection = createServerConnection(Duration.ofMillis(200), cid -> closeCallbackIsCalled.set(true));
        SenderImpl sender = (SenderImpl) new FieldReader(connection, connection.getClass().getDeclaredField("sender")).read();
        when(sender.getStatistics()).thenReturn(mock(SendStatistics.class));
        connection.process(createInitialClientPacket(createDefaultTransportParameters()), metaDataForNow());

        // Then
        verify(sender, timeout(2000)).stop();
        ArgumentCaptor<Runnable> postShutdownAction = ArgumentCaptor.forClass(Runnable.class);
        verify(sender, timeout(2000)).shutdown(postShutdownAction.capture());
        postShutdownAction.getValue().run();  // Simulate sender thread executing post shutdown action
        assertThat(connection.isClosed()).isTrue();
        assertThat(closeCallbackIsCalled.get()).isTrue();
        verify(sender, never()).send(any(ConnectionCloseFrame.class), any(EncryptionLevel.class));
        verify(sender, never()).send(any(ConnectionCloseFrame.class), any(EncryptionLevel.class), any(Consumer.class));
    }

    @Test
    void whenHandshakeTimesOutConnectionTerminatedEventShouldIndicateHandshakeTimeout() throws Exception {
        // Given
        List<ConnectionTerminatedEvent> events = new CopyOnWriteArrayList<>();

        // When
        connection = createServerConnection(Duration.ofMillis(200), cid -> {});
        connection.setConnectionListener(new ConnectionListener() {
            @Override
            public void disconnected(ConnectionTerminatedEvent event) {
                events.add(event);
            }
        });

        // Then
        Instant deadline = Instant.now().plusSeconds(2);
        while (events.isEmpty() && Instant.now().isBefore(deadline)) {
            Thread.sleep(10);
        }
        assertThat(events).hasSize(1);
        assertThat(events.get(0).closeReason()).isEqualTo(ConnectionTerminatedEvent.CloseReason.HandshakeTimeout);
        assertThat(events.get(0).closedByPeer()).isFalse();
    }

    @Test
    void whenHandshakeCompletesInTimeConnectionShouldNotBeDropped() throws Exception {
        // Given
        connection = createServerConnection(Duration.ofMillis(200), cid -> {});
        SenderImpl sender = (SenderImpl) new FieldReader(connection, connection.getClass().getDeclaredField("sender")).read();

        // When
        simulateHandshakeSuccesfullyFinished();
        Thread.sleep(400);

        // Then
        FieldReader fieldReader = new FieldReader(connection, QuicConnectionImpl.class.getDeclaredField("connectionState"));
        assertThat(fieldReader.read()).isEqualTo(QuicConnectionImpl.Status.Connected);
        verify(sender, never()).stop();
    }

    @Test
    void whenHandshakeHasTimedOutHandshakeFinishedShouldNotEstablishConnection() throws Exception {
        // Given
        connection = createServerConnection(Duration.ofMillis(200), cid -> {});
        SenderImpl sender = (SenderImpl) new FieldReader(connection, connection.getClass().getDeclaredField("sender")).read();
        verify(sender, timeout(2000)).shutdown(any(Runnable.class));

        // When
        simulateHandshakeSuccesfullyFinished();

        // Then
        FieldReader fieldReader = new FieldReader(connection, QuicConnectionImpl.class.getDeclaredField("connectionState"));
        assertThat(fieldReader.read()).isNotEqualTo(QuicConnectionImpl.Status.Connected);
        verify(sender, never()).enableAppLevel();
    }
    //endregion

    //region anti amplification
    @Test
    void receivingInitialPacketShouldSetAntiAmplification() throws Exception {
        // Given
        byte[] odcid = hexToBytes("67268378ae7dc13b");
        connection = createServerConnection(tlsServerEngineFactory, odcid);

        // When
        byte[] validInitial = TestUtils.createValidInitial(Version.getDefault());
        connection.increaseAntiAmplificationLimit(validInitial.length);

        // Then
        ArgumentCaptor<Integer> antiAmplificationLimitCaptor = ArgumentCaptor.forClass(Integer.class);
        verify(connection.getSender()).setAntiAmplificationLimit(antiAmplificationLimitCaptor.capture());
        assertThat(antiAmplificationLimitCaptor.getValue()).isEqualTo(3 * validInitial.length);
    }

    @Test
    void receivingInvalidInitialPacketShouldAddToAntiAmplificationLimit() throws Exception {
        // When
        byte[] invalidInitial = TestUtils.createInvalidInitial(Version.getDefault());
        connection.increaseAntiAmplificationLimit(invalidInitial.length);

        // Then
        ArgumentCaptor<Integer> antiAmplificationLimitCaptor = ArgumentCaptor.forClass(Integer.class);
        verify(connection.getSender()).setAntiAmplificationLimit(antiAmplificationLimitCaptor.capture());
        assertThat(antiAmplificationLimitCaptor.getValue()).isEqualTo(3 * invalidInitial.length);
    }

    @Test
    void whenPeerAddressValidatedAntiAmplificationIsDisabled() {
        // When
        connection.process(new HandshakePacket(Version.getDefault(), new byte[0], new byte[0], new CryptoFrame(Version.getDefault(), new byte[300])), mock(PacketMetaData.class));

        // Then
        verify(connection.getSender()).unsetAntiAmplificationLimit();
    }

    @Test
    void whenCreatedAfterRetryAntiAmplificationLimitShouldNotBeSet() throws Exception {
        // Given
        connection = createServerConnection(tlsServerEngineFactory, new byte[8], new byte[8], new byte[8], cid -> {});

        // When
        connection.increaseAntiAmplificationLimit(1200);

        // Then
        verify(connection.getSender(), never()).setAntiAmplificationLimit(anyInt());
    }

    @Test
    void antiAmplificationLimitShouldNeverBecomeNegativeWhenManyBytesAreReceived() {
        // Given
        int datagramSize = 1500;
        int count = 500_000;  // 750 MB in total; 3 * 750 MB > Integer.MAX_VALUE

        // When
        for (int i = 0; i < count; i++) {
            connection.increaseAntiAmplificationLimit(datagramSize);
        }

        // Then
        verify(connection.getSender(), never()).setAntiAmplificationLimit(intThat(limit -> limit < 0));
    }
    //endregion

    //region initial packet validation
    @Test
    void bufferedCryptoShouldBeProcess() throws Exception {
        // Given
        byte[] odcid = new byte[] { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };
        CryptoStream cryptoStream = new CryptoStream(VersionHolder.with(Version.getDefault()), EncryptionLevel.Initial, Role.Server, mock(Logger.class));
        cryptoStream.setBufferMode();

        ClientHello ch = createDefaultClientHello();
        cryptoStream.add(new CryptoFrame(Version.getDefault(), ch.getBytes()));
        connection = createServerConnection(tlsServerEngineFactory, null, new byte[8], odcid, cid -> {}, cryptoStream);

        // When
        connection.process(new InitialPacket(Version.getDefault(), new byte[8], odcid, null, new CryptoFrame()), mock(PacketMetaData.class));

        // Then
        assertThat(cryptoStream.getBufferedMessagesCount()).isEqualTo(0);
    }

    @Test
    void retransmittedInitialPacketShouldBeAccepted() throws Exception {
        byte[] odcid = new byte[] { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };
        connection = createServerConnection(tlsServerEngineFactory, odcid);
        CryptoFrame firstFrame = mock(CryptoFrame.class);
        CryptoFrame secondFrame = mock(CryptoFrame.class);
        InitialPacket packet1 = new InitialPacket(Version.getDefault(), new byte[8], odcid, null, firstFrame);
        InitialPacket packet2 = new InitialPacket(Version.getDefault(), new byte[8], odcid, null, secondFrame);
        connection.process(packet1, metaDataForNow());
        connection.process(packet2, metaDataForNow());

        verify(firstFrame).accept(any(FrameProcessor.class), any(QuicPacket.class), any(PacketMetaData.class));
        verify(secondFrame).accept(any(FrameProcessor.class), any(QuicPacket.class), any(PacketMetaData.class));
    }
    //endregion

    //region handle missing or dicarded keys
    @Test
    void whenHandshakePacketIsProcessedInitialKeysShouldBeDiscarded() throws NoSuchFieldException {
        ConnectionSecrets connectionSecrets = mock(ConnectionSecrets.class);
        FieldSetter.setField(connection, QuicConnectionImpl.class.getDeclaredField("connectionSecrets"), connectionSecrets);

        // When
        connection.process(mock(HandshakePacket.class), mock(PacketMetaData.class));

        // Then
        verify(connectionSecrets).discardKeys(argThat(level -> level == EncryptionLevel.Initial));
    }

    @Test
    void whenHandshakeCompletesHandshakeShouldBeDiscarded() throws NoSuchFieldException, TlsProtocolException {
        ConnectionSecrets connectionSecrets = mock(ConnectionSecrets.class);
        FieldSetter.setField(connection, QuicConnectionImpl.class.getDeclaredField("connectionSecrets"), connectionSecrets);

        List<Extension> clientExtensions = List.of(alpn, createTransportParametersExtension());
        connection.extensionsReceived(clientExtensions);

        // When
        connection.handshakeFinished();

        // Then
        verify(connectionSecrets).discardKeys(argThat(level -> level == EncryptionLevel.Handshake));
    }
    //endregion

    //region change settings after handshake
    @Test
    void settingSmallerDefaultUniBufferSizeShouldBeAccepted() throws Exception {
        // Given
        simulateHandshakeSuccesfullyFinished();

        // When
        connection.setDefaultUnidirectionalStreamReceiveBufferSize(1029);

        // Then
        assertThat(connection.getStreamManager().getMaxUnidirectionalStreamBufferSize()).isEqualTo(1029);
    }

    @Test
    void settingSmallerDefaultBidiBufferSizeShouldBeAccepted() throws Exception {
        // Given
        simulateHandshakeSuccesfullyFinished();

        // When
        connection.setDefaultBidirectionalStreamReceiveBufferSize(1027);

        // Then
        assertThat(connection.getStreamManager().getMaxBidirectionalStreamBufferSize()).isEqualTo(1027);
    }

    @Test
    void settingDefaultUniBufferSizeGreaterThanConnectionBufferLeadsToException() throws Exception {
        // Given
        simulateHandshakeSuccesfullyFinished();

        // When
        assertThatThrownBy(() -> connection.setDefaultUnidirectionalStreamReceiveBufferSize(10_000_111))
                // Then
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void settingDefaultBidiBufferSizeGreaterThanConnectionBufferLeadsToException() throws Exception {
        // Given
        simulateHandshakeSuccesfullyFinished();

        // When
        assertThatThrownBy(() -> connection.setDefaultBidirectionalStreamReceiveBufferSize(10_000_111))
                // Then
                .isInstanceOf(IllegalArgumentException.class);
    }
    //endregion

    //region path challenge
    @Test
    void whenMigrationIsDisabledPathChallengeFromAlternativeAddressShouldNotBeAnswered() throws Exception {
        // Given
        // Client uses zero-length connection ID, so absence of connection ID for alternative address cannot prevent sending
        connection = createServerConnection(tlsServerEngineFactory, null, new byte[0], new byte[8], cid -> {});
        when(socketManager.getClientAddress()).thenReturn(new InetSocketAddress(InetAddress.getLoopbackAddress(), 6000));
        InetSocketAddress alternativeAddress = new InetSocketAddress(InetAddress.getLoopbackAddress(), 6001);
        PacketMetaData metaData = new PacketMetaData(Instant.now(), alternativeAddress, 0, 1200);

        // When
        PathChallengeFrame pathChallengeFrame = new PathChallengeFrame(Version.getDefault(), new byte[8]);
        connection.process(pathChallengeFrame, mock(QuicPacket.class), metaData);

        // Then
        verify(connection.getSender(), never()).sendAlternateAddress(any(QuicFrame.class), any(InetSocketAddress.class), any());
        verify(connection.getSender(), never()).send(any(QuicFrame.class), any(EncryptionLevel.class), any(Consumer.class));
    }

    @Test
    void whenMigrationIsDisabledPathChallengeFromClientAddressShouldBeAnswered() throws Exception {
        // Given
        InetSocketAddress clientAddress = new InetSocketAddress(InetAddress.getLoopbackAddress(), 6000);
        when(socketManager.getClientAddress()).thenReturn(clientAddress);
        PacketMetaData metaData = new PacketMetaData(Instant.now(), clientAddress, 0, 1200);

        // When
        PathChallengeFrame pathChallengeFrame = new PathChallengeFrame(Version.getDefault(), new byte[8]);
        connection.process(pathChallengeFrame, mock(QuicPacket.class), metaData);

        // Then
        verify(connection.getSender()).send(argThat(frame -> frame instanceof PathResponseFrame), eq(EncryptionLevel.App), any(Consumer.class));
    }

    @Test
    void whenMigrationIsEnabledPathChallengeFromAlternativeAddressShouldBeAnsweredOnThatAddress() throws Exception {
        // Given
        System.setProperty("tech.kwik.server.connection-migration.enabled", "true");
        try {
            // Client uses zero-length connection ID, so absence of connection ID for alternative address cannot prevent sending
            connection = createServerConnection(tlsServerEngineFactory, null, new byte[0], new byte[8], cid -> {});
        }
        finally {
            System.clearProperty("tech.kwik.server.connection-migration.enabled");
        }
        Object pathValidator = new FieldReader(connection, connection.getClass().getDeclaredField("pathValidator")).read();
        FieldSetter.setField(pathValidator, "sender", connection.getSender());
        when(socketManager.getClientAddress()).thenReturn(new InetSocketAddress(InetAddress.getLoopbackAddress(), 6000));
        InetSocketAddress alternativeAddress = new InetSocketAddress(InetAddress.getLoopbackAddress(), 6001);
        int receivedDatagramSize = 1 + 4 + 9 + 16;
        PacketMetaData metaData = new PacketMetaData(Instant.now(), alternativeAddress, 0, receivedDatagramSize);

        // When
        PathChallengeFrame pathChallengeFrame = new PathChallengeFrame(Version.getDefault(), new byte[8]);
        connection.process(pathChallengeFrame, mock(QuicPacket.class), metaData);

        // Then
        verify(connection.getSender()).sendAlternateAddress(argThat(frame -> frame instanceof PathResponseFrame), eq(alternativeAddress), argThat(options -> options.doNotPad()));
    }

    @Test
    void whenMigrationIsEnabledPathChallengeFromClientAddressShouldBeAnswered() throws Exception {
        // Given
        System.setProperty("tech.kwik.server.connection-migration.enabled", "true");
        try {
            connection = createServerConnection(tlsServerEngineFactory, null, new byte[0], new byte[8], cid -> {});
        }
        finally {
            System.clearProperty("tech.kwik.server.connection-migration.enabled");
        }
        Object pathValidator = new FieldReader(connection, connection.getClass().getDeclaredField("pathValidator")).read();
        FieldSetter.setField(pathValidator, "sender", connection.getSender());
        InetSocketAddress clientAddress = new InetSocketAddress(InetAddress.getLoopbackAddress(), 6000);
        when(socketManager.getClientAddress()).thenReturn(clientAddress);
        int receivedDatagramSize = 1 + 4 + 9 + 16;
        PacketMetaData metaData = new PacketMetaData(Instant.now(), clientAddress, 0, receivedDatagramSize);

        // When
        PathChallengeFrame pathChallengeFrame = new PathChallengeFrame(Version.getDefault(), new byte[8]);
        connection.process(pathChallengeFrame, mock(QuicPacket.class), metaData);

        // Then
        // A path response sent with the regular send method is padded to 1200 bytes by the packet assembler.
        verify(connection.getSender()).send(argThat(frame -> frame instanceof PathResponseFrame), eq(EncryptionLevel.App), any(Consumer.class));
        verify(connection.getSender(), never()).sendAlternateAddress(any(QuicFrame.class), any(InetSocketAddress.class), any());
    }
    //endregion

    //region test helper methods
    private PacketMetaData metaDataForNow() {
        InetSocketAddress sourceAddress = new InetSocketAddress(52719);
        return new PacketMetaData(Instant.now(), sourceAddress, 0, 1204);
    }

    static Stream<TransportParameters> provideTransportParametersWithInvalidValue() {
        TransportParameters invalidMaxUdpPayloadSize = createDefaultTransportParameters();
        invalidMaxUdpPayloadSize.setMaxUdpPayloadSize(1199);

        TransportParameters invalidAckDelayExponent = createDefaultTransportParameters();
        invalidAckDelayExponent.setAckDelayExponent(21);

        TransportParameters invalidMaxAckDelay = createDefaultTransportParameters();
        invalidMaxAckDelay.setMaxAckDelay(0x4001);  // 2^14 + 1

        TransportParameters invalidActiveConnectionIdLimit = createDefaultTransportParameters();
        invalidActiveConnectionIdLimit.setActiveConnectionIdLimit(1);

        TransportParameters incorrectInitialSourceConnectionId = createDefaultTransportParameters();
        incorrectInitialSourceConnectionId.setInitialSourceConnectionId(new byte[] { 0, 0, 7, 0, 0, 0, 0, 0 });

        return Stream.of(invalidMaxUdpPayloadSize, invalidAckDelayExponent, invalidMaxAckDelay,
                invalidActiveConnectionIdLimit, incorrectInitialSourceConnectionId);
    }

    static Stream<TransportParameters> provideInvalidTransportParametersForClient() {
        TransportParameters withOriginalDestinationConnectionId = createDefaultTransportParameters();
        withOriginalDestinationConnectionId.setOriginalDestinationConnectionId(new byte[8]);

        TransportParameters withPreferredAddress = createDefaultTransportParameters();
        withPreferredAddress.setPreferredAddress(new TransportParameters.PreferredAddress());

        TransportParameters withRetrySourceConnectionId = createDefaultTransportParameters();
        withRetrySourceConnectionId.setRetrySourceConnectionId(new byte[8]);

        TransportParameters withStatelessResetToken = createDefaultTransportParameters();
        withStatelessResetToken.setStatelessResetToken(new byte[16]);

        return Stream.of(withOriginalDestinationConnectionId, withPreferredAddress, withRetrySourceConnectionId, withStatelessResetToken);
    }

    private ServerConnectionImpl createServerConnection(TlsServerEngineFactory tlsServerEngineFactory, byte[] odcid) throws Exception {
        if (odcid == null) {
            odcid = new byte[]{ 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };
        }
        return createServerConnection(tlsServerEngineFactory, null, new byte[8], odcid, cid -> {});
    }
    private ServerConnectionImpl createServerConnection(TlsServerEngineFactory tlsServerEngineFactory, byte[] retryScid, byte[] clientCid, byte[] odcid, Consumer<ServerConnectionImpl> closeCallback) throws Exception {
        return createServerConnection(tlsServerEngineFactory, retryScid, clientCid, odcid, closeCallback, null);
    }

    private ServerConnectionImpl createServerConnection(TlsServerEngineFactory tlsServerEngineFactory, byte[] retryScid, byte[] clientCid, byte[] odcid, Consumer<ServerConnectionImpl> closeCallback, CryptoStream cryptoStream) throws Exception {
        return createServerConnection(tlsServerEngineFactory, retryScid, clientCid, odcid, closeCallback, cryptoStream, ServerConnectorImpl.DEFAULT_HANDSHAKE_TIMEOUT);
    }

    private ServerConnectionImpl createServerConnection(Duration handshakeTimeout, Consumer<ServerConnectionImpl> closeCallback) throws Exception {
        byte[] odcid = { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };
        return createServerConnection(createTlsServerEngine(), null, new byte[8], odcid, closeCallback, null, handshakeTimeout);
    }

    private ServerConnectionImpl createServerConnection(TlsServerEngineFactory tlsServerEngineFactory, byte[] retryScid, byte[] clientCid, byte[] odcid, Consumer<ServerConnectionImpl> closeCallback, CryptoStream cryptoStream, Duration handshakeTimeout) throws Exception {
        ApplicationProtocolRegistry applicationProtocolRegistry = new ApplicationProtocolRegistry();
        ApplicationProtocolConnectionFactory applicationProtocolConnectionFactory = mock(ApplicationProtocolConnectionFactory.class);
        when(applicationProtocolConnectionFactory.createConnection(anyString(), any(QuicConnection.class))).thenReturn(Mockito.mock(ApplicationProtocolConnection.class));
        applicationProtocolRegistry.registerApplicationProtocol("hq-29", applicationProtocolConnectionFactory);

        ServerConnectionImpl connection = new ServerConnectionImpl(Version.getDefault(), mock(DatagramSocket.class),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 6000), clientCid, odcid, retryScid, cryptoStream,
                tlsServerEngineFactory, getDefaultConfiguration(), List.of(),
                applicationProtocolRegistry, Mockito.mock(ServerConnectionRegistry.class), closeCallback, handshakeTimeout, mock(Logger.class));

        SenderImpl sender = mock(SenderImpl.class);
        FieldSetter.setField(connection, connection.getClass().getDeclaredField("sender"), sender);
        socketManager = mock(ServerConnectionSocketManager.class);
        when(socketManager.send(any(), any(InetSocketAddress.class))).thenReturn(Instant.now());
        FieldSetter.setField(connection, connection.getClass().getDeclaredField("socketManager"), socketManager);
        return connection;
    }

    private static ServerConnectionConfig getDefaultConfiguration() {
        return ServerConnectionConfig.builder()
                .maxIdleTimeoutInSeconds(30)
                .maxUnidirectionalStreamBufferSize(1_000_000)
                .maxBidirectionalStreamBufferSize(1_000_000)
                .maxConnectionBufferSize(10_000_000)
                .maxOpenPeerInitiatedUnidirectionalStreams(10)
                .maxOpenPeerInitiatedBidirectionalStreams(100)
                .connectionIdLength(8)
                .build();
    }

    private TlsServerEngineFactory createTlsServerEngine() {
        TlsServerEngineFactory tlsServerEngineFactory = mock(TlsServerEngineFactory.class);

        when(tlsServerEngineFactory.createServerEngine(any(ServerMessageSender.class), any(TlsStatusEventHandler.class))).then(new Answer<TlsServerEngine>() {
            @Override
            public TlsServerEngine answer(InvocationOnMock invocation) throws Throwable {
                tlsServerEngine = new MockTlsServerEngine(mock(X509Certificate.class), null, invocation.getArgument(0), invocation.getArgument(1));
                return tlsServerEngine;
            }
        });
        return tlsServerEngineFactory;
    }

    private InitialPacket createInitialClientPacket(TransportParameters clientTransportParameters) {
        return createInitialClientPacket(createTransportParametersExtension(clientTransportParameters));
    }

    private InitialPacket createInitialClientPacket(QuicTransportParametersExtension transportParametersExtensionportParameters) {
        List<Extension> clientExtensions = List.of(alpn, transportParametersExtensionportParameters);
        return createInitialClientPacket(clientExtensions);
    }

    private InitialPacket createInitialClientPacket(List<Extension> clientExtensions) {
        ClientHello ch = createDefaultClientHello(clientExtensions);
        CryptoFrame cryptoFrame = new CryptoFrame(Version.getDefault(), ch.getBytes());
        return new InitialPacket(Version.getDefault(), new byte[8], new byte[8], null, cryptoFrame);
    }

    private ClientHello createDefaultClientHello() {
        List<Extension> clientExtensions = List.of(alpn, createTransportParametersExtension());
        return createDefaultClientHello(clientExtensions);
    }

    private ClientHello createDefaultClientHello(TlsConstants.CipherSuite cipherSuite) {
        List<Extension> clientExtensions = List.of(alpn, createTransportParametersExtension());
        return new ClientHello("localhost",
                List.of(new KeyShareExtension.KeyShareEntry(TlsConstants.NamedGroup.secp256r1, KEY_EXCHANGE_DATA)), false,
                List.of(cipherSuite),
                List.of(TlsConstants.SignatureScheme.rsa_pss_pss_sha256),
                List.of(TlsConstants.NamedGroup.secp256r1),
                clientExtensions,
                null,
                ClientHello.PskKeyEstablishmentMode.both);
    }

    private ClientHello createDefaultClientHello(List<Extension> clientExtensions) {
        return new ClientHello("localhost",
                List.of(new KeyShareExtension.KeyShareEntry(TlsConstants.NamedGroup.secp256r1, KEY_EXCHANGE_DATA)), false,
                List.of(TlsConstants.CipherSuite.TLS_AES_128_GCM_SHA256),
                List.of(TlsConstants.SignatureScheme.rsa_pss_pss_sha256),
                List.of(TlsConstants.NamedGroup.secp256r1),
                clientExtensions,
                null,
                ClientHello.PskKeyEstablishmentMode.both);
    }

    private static TransportParameters createDefaultTransportParameters() {
        TransportParameters tp = new TransportParameters();
        tp.setInitialSourceConnectionId(new byte[8]);
        return tp;
    }

    private QuicTransportParametersExtension createTransportParametersExtension() {
        return new QuicTransportParametersExtension(Version.getDefault(), createDefaultTransportParameters(), Role.Client);
    }

    private QuicTransportParametersExtension createTransportParametersExtension(TransportParameters transportParameters) {
        return new QuicTransportParametersExtension(Version.getDefault(), transportParameters, Role.Client);
    }

    private QuicTransportParametersExtension createTransportParametersExtension(TransportParameters.VersionInformation versionInfo) {
        TransportParameters transportParameters = createDefaultTransportParameters();
        transportParameters.setVersionInformation(versionInfo);
        return new QuicTransportParametersExtension(Version.getDefault(), transportParameters, Role.Client);
    }

    private ConnectionSecrets spyOnConnectionSecrets() throws Exception {
        ConnectionSecrets connectionSecrets = spy((ConnectionSecrets) new FieldReader(connection, QuicConnectionImpl.class.getDeclaredField("connectionSecrets")).read());
        FieldSetter.setField(connection, QuicConnectionImpl.class. getDeclaredField("connectionSecrets"), connectionSecrets);
        return connectionSecrets;
    }

    private void simulateHandshakeSuccesfullyFinished() throws Exception {
        List<Extension> clientExtensions = List.of(alpn, createTransportParametersExtension());
        connection.extensionsReceived(clientExtensions);
        connection.earlySecretsKnown();
        connection.handshakeSecretsKnown();
        connection.handshakeFinished();
    }

    static class MockTlsServerEngine extends TlsServerEngineImpl {

        private Supplier<TlsProtocolException> exceptionSupplier;

        public MockTlsServerEngine(X509Certificate serverCertificate, PrivateKey certificateKey, ServerMessageSender serverMessageSender, TlsStatusEventHandler tlsStatusHandler) {
            super(List.of(serverCertificate), certificateKey, Collections.emptyList(), serverMessageSender, tlsStatusHandler, null, null);
        }

        @Override
        public void received(ClientHello clientHello, ProtectionKeysType keyType) throws TlsProtocolException, IOException {
            if (exceptionSupplier != null) {
                throw exceptionSupplier.get();
            }
            statusHandler.extensionsReceived(clientHello.getExtensions());
        }

        public void injectErrorInReceivingClientHello(Supplier<TlsProtocolException> exceptionSupplier) {
            this.exceptionSupplier = exceptionSupplier;
        }

        @Override
        public TlsConstants.CipherSuite getSelectedCipher() {
            return TlsConstants.CipherSuite.TLS_AES_128_GCM_SHA256;
        }

        @Override
        public byte[] getClientEarlyTrafficSecret() {
            return new byte[32];
        }

        @Override
        public byte[] getClientHandshakeTrafficSecret() {
            return new byte[32];
        }

        @Override
        public byte[] getServerHandshakeTrafficSecret() {
            return new byte[32];
        }

        @Override
        public byte[] getClientApplicationTrafficSecret() {
            return new byte[32];
        }

        @Override
        public byte[] getServerApplicationTrafficSecret() {
            return new byte[32];
        }
    }

    /**
     * For testing behaviour when invalid parameters are sent (for client or server), the serialize method must be
     * overridden, because the original will check for each parameter whether it is valid to sent for the given role.
     */
    static class QuicTransportParametersExtensionTest extends QuicTransportParametersExtension {

        private TransportParameters transportParameters;

        QuicTransportParametersExtensionTest(TransportParameters transportParameters) {
            super(Version.getDefault(), transportParameters, Role.Client);
            this.transportParameters = transportParameters;
        }

        @Override
        protected void serialize() {
            super.serialize();

            ByteBuffer extendedBuffer = ByteBuffer.allocate(1024);
            extendedBuffer.put(getBytes());

            if (transportParameters.getOriginalDestinationConnectionId() != null) {
                addTransportParameter(extendedBuffer, original_destination_connection_id, transportParameters.getOriginalDestinationConnectionId());
            }
            if (transportParameters.getPreferredAddress() != null) {
                byte[] addressData = new byte[41];
                addressData[0] = 123;   // IP address must not be all 0
                addTransportParameter(extendedBuffer, preferred_address, addressData);
            }
            if (transportParameters.getRetrySourceConnectionId() != null) {
                addTransportParameter(extendedBuffer, retry_source_connection_id, transportParameters.getRetrySourceConnectionId());
            }
            if (transportParameters.getStatelessResetToken() != null) {
                addTransportParameter(extendedBuffer, stateless_reset_token, transportParameters.getStatelessResetToken());
            }

            int length = extendedBuffer.position();
            extendedBuffer.limit(length);

            int extensionsSize = length - 2 - 2;  // 2 bytes for the length itself and 2 for the type
            extendedBuffer.putShort(2, (short) extensionsSize);

            byte[] data = new byte[length];
            extendedBuffer.flip();
            extendedBuffer.get(data);

            FieldSetter.setField(this, QuicTransportParametersExtension.class, "data", data);
        }
    }
    //endregion
}